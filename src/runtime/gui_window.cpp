#include "gui_runtime.hpp"

#ifdef _WIN32
#include <algorithm>
#include "guest_path.hpp"
#include "win2win/win32_state.hpp"
#include <mmsystem.h>
#include <cstring>

namespace wr::gui_runtime {

namespace {
U32 scalar(std::uintptr_t n){
    if(n>0xffffffffull && n<0xffffffff80000000ull)throw std::runtime_error("native window parameter is not a 32-bit scalar");
    return U32(n);
}

// System message payloads which contain neither pointers nor native handles.
// No 'all small integers are safe' heuristic is used for unknown system IDs.
bool scalar_message(UINT m){
    if(m>=WM_USER)return true;
    if((m>=WM_KEYFIRST && m<=WM_KEYLAST) || (m>=WM_MOUSEFIRST && m<=WM_MOUSELAST) || (m>=WM_NCMOUSEMOVE && m<=WM_NCXBUTTONDBLCLK))return true;
    // WinMM notifications carry guest stream tokens and guest WAVEHDR addresses.
    if(m>=MM_WOM_OPEN && m<=MM_WIM_DATA)return true;
    switch(m){case WM_NULL:case WM_DESTROY:case WM_MOVE:case WM_SIZE:case WM_ENABLE:case WM_SETREDRAW:case WM_PAINT:case WM_CLOSE:case WM_QUERYENDSESSION:case WM_QUERYOPEN:case WM_ENDSESSION:case WM_SHOWWINDOW:case WM_CANCELMODE:case WM_CHILDACTIVATE:case WM_GETTEXTLENGTH:case WM_DESTROYCLIPBOARD:case WM_TIMECHANGE:case WM_SYSCOLORCHANGE:case WM_FONTCHANGE:case WM_THEMECHANGED:case WM_POWERBROADCAST:case WM_DEVICECHANGE:case WM_NCDESTROY:case WM_NCHITTEST:case WM_SYNCPAINT:case WM_SYSCOMMAND:case WM_DISPLAYCHANGE:case WM_INITMENU:case WM_INITMENUPOPUP:case WM_MENUSELECT:case WM_MENUCHAR:case WM_ENTERIDLE:case WM_CHANGEUISTATE:case WM_UPDATEUISTATE:case WM_QUERYUISTATE:case WM_ENTERMENULOOP:case WM_EXITMENULOOP:case WM_ENTERSIZEMOVE:case WM_EXITSIZEMOVE:case WM_MOUSEHOVER:case WM_MOUSELEAVE:case WM_NCMOUSEHOVER:case WM_NCMOUSELEAVE:case WM_IME_SETCONTEXT:case WM_IME_NOTIFY:case WM_IME_STARTCOMPOSITION:case WM_IME_ENDCOMPOSITION:case WM_IME_COMPOSITION:case WM_IME_CHAR:case WM_IME_KEYDOWN:case WM_IME_KEYUP:case WM_TIMER:case WM_QUIT:case WM_DWMCOMPOSITIONCHANGED:case WM_DWMNCRENDERINGCHANGED:case WM_DWMCOLORIZATIONCOLORCHANGED:case WM_DWMWINDOWMAXIMIZEDCHANGE:return true;default:return false;}
}
}

struct Frame {
    Gui& g;Process& p;std::shared_ptr<Window> w;UINT message;WPARAM native_w;LPARAM native_l;U32 wp{},lp{};
    Scratch scratch;std::function<void()> to_native=[]{},to_guest=[]{};std::vector<U32> transient;
    Frame(Gui& gui,std::shared_ptr<Window> window,UINT m,WPARAM a,LPARAM b):g(gui),p(gui.p),w(std::move(window)),message(m),native_w(a),native_l(b),scratch(p){
        try{marshal();}
        catch(const GuestFault&){throw;}
        catch(const std::runtime_error& e){g.unsupported("native window message "+hex(message)+": "+e.what());}
        g.frames.push_back(this);
    }
    ~Frame(){if(!g.frames.empty() && g.frames.back()==this)g.frames.pop_back();for(auto id:transient)g.handles.erase(id);}
    U32 borrow(Kind kind,std::uintptr_t native){if(!native)return 0;const auto id=g.token(kind,native,0,false,false);transient.push_back(id);return id;}
    void plain(void* native,std::size_t n){if(!native)g.unsupported("null native structure in window callback");lp=scratch.alloc(n);auto* b=static_cast<std::uint8_t*>(native);to_guest=[this,b,n]{p.memory.copy_in(lp,std::span(b,n));};to_native=[this,b,n]{auto v=read_bytes(p,lp,n);std::copy(v.begin(),v.end(),b);};to_guest();}
    void position(WINDOWPOS* host,U32 at) {
        p.memory.store(at,g.window_token(host->hwnd),32);p.memory.store(at+4,g.ztoken(host->hwndInsertAfter),32);
        const std::array<U32,5> values{U32(host->x),U32(host->y),U32(host->cx),U32(host->cy),host->flags};for(unsigned i=0;i<5;++i)p.memory.store(at+8+4*i,values[i],32);
    }
    void unposition(WINDOWPOS* host,U32 at){if(g.message_window(p.memory.load(at,32))!=host->hwnd)g.unsupported("WINDOWPOS target replacement");host->hwndInsertAfter=g.zorder(p.memory.load(at+4,32));host->x=signed32(p.memory.load(at+8,32));host->y=signed32(p.memory.load(at+12,32));host->cx=signed32(p.memory.load(at+16,32));host->cy=signed32(p.memory.load(at+20,32));host->flags=p.memory.load(at+24,32);}
    void marshal(){
        static_assert(sizeof(RECT)==16 && sizeof(MINMAXINFO)==40 && sizeof(STYLESTRUCT)==8);
        switch(message){
        case WM_NCCREATE:case WM_CREATE:{
            auto* cs=reinterpret_cast<CREATESTRUCTA*>(native_l);if(!cs || cs->lpCreateParams!=w.get())g.unsupported("unexpected native creation payload");
            lp=scratch.alloc(48);wp=scalar(native_w);const U32 title=scratch.string(w->title),name=w->create[1]<65536?w->create[1]:scratch.string(w->klass->logical);
            const std::array<U32,12> fields{w->create[11],w->create[10],w->create[9],w->create[8],U32(cs->cy),U32(cs->cx),U32(cs->y),U32(cs->x),U32(cs->style),title,name,cs->dwExStyle};
            for(unsigned n=0;n<fields.size();++n)p.memory.store(lp+4*n,fields[n],32);
            // CREATESTRUCT is an input notification. The native context pointer,
            // module and class registration must not be replaced by guest values.
            to_native=[this,fields]{for(unsigned n:{0u,1u,2u,3u,9u,10u})if(p.memory.load(lp+4*n,32)!=fields[n])g.unsupported("CREATESTRUCT pointer/handle replacement is not supported");};break;}
        case WM_GETMINMAXINFO:wp=scalar(native_w);plain(reinterpret_cast<void*>(native_l),40);break;
        case WM_WINDOWPOSCHANGING:case WM_WINDOWPOSCHANGED:{
            auto* pos=reinterpret_cast<WINDOWPOS*>(native_l);if(!pos)g.unsupported("null WINDOWPOS");wp=scalar(native_w);lp=scratch.alloc(28);
            to_guest=[this,pos]{position(pos,lp);};to_native=[this,pos]{unposition(pos,lp);};to_guest();break;}
        case WM_NCCALCSIZE:{
            wp=scalar(native_w);if(!wp){plain(reinterpret_cast<void*>(native_l),16);break;}
            auto* cs=reinterpret_cast<NCCALCSIZE_PARAMS*>(native_l);if(!cs || !cs->lppos)g.unsupported("null NCCALCSIZE payload");lp=scratch.alloc(52);const U32 pos=scratch.alloc(28);
            to_guest=[this,cs,pos]{p.memory.copy_in(lp,std::span(reinterpret_cast<const std::uint8_t*>(cs->rgrc),48));p.memory.store(lp+48,pos,32);position(cs->lppos,pos);};
            to_native=[this,cs,pos]{if(p.memory.load(lp+48,32)!=pos)g.unsupported("NCCALCSIZE pointer replacement");auto bytes=read_bytes(p,lp,48);std::copy(bytes.begin(),bytes.end(),reinterpret_cast<std::uint8_t*>(cs->rgrc));unposition(cs->lppos,pos);};to_guest();break;}
        case WM_STYLECHANGING:case WM_STYLECHANGED:wp=scalar(native_w);plain(reinterpret_cast<void*>(native_l),8);break;
        case WM_SIZING:case WM_MOVING:wp=scalar(native_w);plain(reinterpret_cast<void*>(native_l),16);break;
        case WM_SETTEXT:case WM_SETTINGCHANGE:{wp=scalar(native_w);const auto* text=reinterpret_cast<const char*>(native_l);if(!text){lp=0;break;}std::size_t n=0;while(n<32768 && text[n])++n;if(n==32768)g.unsupported("oversized native window text");lp=scratch.string(std::string(text,n));break;}
        case WM_GETTEXT:{wp=scalar(native_w);if(wp>32768)g.unsupported("oversized native text output");if(!native_l && wp)g.unsupported("null native text output");lp=wp?scratch.alloc(wp):0;break;}
        case WM_SETCURSOR:case WM_SETFOCUS:case WM_KILLFOCUS:case WM_CONTEXTMENU:case WM_MOUSEACTIVATE:case WM_APPCOMMAND:wp=g.window_token(reinterpret_cast<HWND>(native_w));lp=scalar(std::uintptr_t(native_l));break;
        case WM_ACTIVATE:case WM_CAPTURECHANGED:wp=scalar(native_w);lp=g.window_token(reinterpret_cast<HWND>(native_l));break;
        case WM_INPUTLANGCHANGE:case WM_INPUTLANGCHANGEREQUEST:wp=scalar(native_w);lp=g.token(Kind::keyboard_layout,std::uintptr_t(native_l));break;
        case WM_ACTIVATEAPP:wp=scalar(native_w);lp=U32(native_l)==GetCurrentThreadId()?1u:scalar(std::uintptr_t(native_l));break;
        case WM_NCACTIVATE:wp=scalar(native_w);lp=native_l==-1?0xffffffffu:g.window_token(reinterpret_cast<HWND>(native_l));break;
        case WM_ERASEBKGND:wp=borrow(Kind::borrowed_dc,std::uintptr_t(native_w));lp=scalar(std::uintptr_t(native_l));break;
        case WM_NCPAINT:wp=native_w<=1?U32(native_w):borrow(Kind::region,std::uintptr_t(native_w));lp=scalar(std::uintptr_t(native_l));break;
        case WM_SETICON:wp=scalar(native_w);lp=g.token(Kind::icon,std::uintptr_t(native_l));break;
        case WM_GETICON:wp=scalar(native_w);lp=scalar(std::uintptr_t(native_l));break;
        case WM_PARENTNOTIFY:
            wp=scalar(native_w);
            if(LOWORD(wp)==WM_CREATE || LOWORD(wp)==WM_DESTROY)
                lp=g.window_token(reinterpret_cast<HWND>(native_l));
            else lp=scalar(std::uintptr_t(native_l));
            break;
        case WM_COMMAND:wp=scalar(native_w);lp=g.window_token(reinterpret_cast<HWND>(native_l));break;
        default:
            if(!scalar_message(message) || (message==WM_TIMER && native_l))g.unsupported("unmarshalled native window message "+hex(message));
            wp=scalar(native_w);lp=scalar(std::uintptr_t(native_l));break;
        }
    }
};
LRESULT CALLBACK Gui::procedure(HWND hwnd,UINT message,WPARAM a,LPARAM b) noexcept {
    std::shared_ptr<Window> window;
    try {
        if(auto it=window_owners.find(hwnd);it!=window_owners.end())window=it->second.lock();
        if(!window && !creating.empty()){
            window=creating.back();window->native=hwnd;window->alive=true;window_owners[hwnd]=window;
            auto& h=window->gui->handles.at(window->id);h.native=reinterpret_cast<std::uintptr_t>(hwnd);
        }
        if(!window)return DefWindowProcA(hwnd,message,a,b);
        auto& g=*window->gui;
        auto forget=[&]{if(message==WM_NCDESTROY){window_owners.erase(hwnd);window->alive=false;g.clipboard_window_destroyed(window->id);if(window->counted)++g.destroyed;}};
        if(g.stopping || g.failure || g.p.exited()){
            const auto value=(g.failure && message==WM_NCCREATE)?0:(g.failure && message==WM_CREATE)?-1:DefWindowProcA(hwnd,message,a,b);forget();return value;
        }
        // Post-Windows-2000 host non-client/accessibility/broadcast transport is handled
        // by the host. Its undocumented or host-struct native pointers never enter the guest.
        // Accessibility clients also probe custom windows with CB_GETCOMBOBOXINFO.
        // This is a native COMBOBOXINFO output pointer and the custom class's
        // default procedure reports that it is not a native combo box.
        const auto fits_guest_scalar=[](std::uintptr_t value){return value<=0xffffffffull || value>=0xffffffff80000000ull;};
        if((message>=0xc000 && (!fits_guest_scalar(a) || !fits_guest_scalar(std::uintptr_t(b)))) ||
           message==0x60 || (message>=0x90 && message<=0x95) || message==0xae || message==0xaf || message==WM_GETOBJECT ||
           message==CB_GETCOMBOBOXINFO ||
           (message>=0x31e && message<=0x321) || message==0x33f || message==0x02e0 ||
           ((message==WM_DEVICECHANGE || message==WM_POWERBROADCAST) && b!=0)){
            ++g.host_only;g.host_only_ids.insert(message);return DefWindowProcA(hwnd,message,a,b);
        }
        Frame frame(g,window,message,a,b);++g.callbacks;
        const std::array<U32,4> args{window->id,message,frame.wp,frame.lp};const auto result=g.p.callback(window->procedure,args);
        frame.to_native();
        if(message==WM_GETTEXT && frame.wp){const auto size=std::min<std::size_t>(std::uint64_t(result)+1,frame.wp);auto text=read_bytes(g.p,frame.lp,size);std::copy(text.begin(),text.end(),reinterpret_cast<std::uint8_t*>(b));}
        LRESULT returned=signed_param(result);
        if(message==WM_GETICON || message==WM_SETICON)returned=reinterpret_cast<LRESULT>(g.get<HICON>(result,Kind::icon,true));
        forget();return returned;
    }catch(...){
        if(window){auto& g=*window->gui;if(!g.failure)g.failure=std::current_exception();if(message==WM_NCDESTROY){window_owners.erase(hwnd);window->alive=false;g.clipboard_window_destroyed(window->id);}}
        // Exceptions are saved and rethrown at the calling API boundary, never
        // allowed to cross Windows' WNDPROC ABI or disappear as fake success.
        return message==WM_CREATE?-1:0;
    }
}

U32 Gui::register_class(Args a,bool extended){
    const U32 at=a[0];
    p.memory.check(at,extended?48:40,Memory::Read);
    std::array<U32,12> v{};
    v[0]=48;
    const unsigned first=extended?0:1, last=extended?12:11;
    for(unsigned i=first;i<last;++i)v[i]=p.memory.load(at+4*(i-first),32);
    if(v[0]!=48){p.set_error(87);return 0;}if(!class_instance(v[5]))unsupported("foreign module class registration");
    if(v[9])unsupported("class menu resources are not implemented");
    if(v[3]>32768 || v[4]>32768 || !v[2] || v[10]<65536){p.set_error(87);return 0;}p.memory.check(v[2],1,Memory::Execute);
    const auto name=p.read_string(v[10],256);if(name.empty()){p.set_error(87);return 0;}
    if(classes.contains(name)){p.set_error(1410);return 0;}
    auto c=std::make_shared<WindowClass>();c->logical=name;c->native="Win2Win."+std::to_string(GetCurrentProcessId())+"."+std::to_string(reinterpret_cast<std::uintptr_t>(this))+"."+name;
    c->procedure=v[2];c->instance=v[5];c->style=v[1];c->extra=v[4];
    WNDCLASSEXA wc{};wc.cbSize=sizeof(wc);wc.style=v[1];wc.lpfnWndProc=procedure;wc.cbClsExtra=int(v[3]);wc.cbWndExtra=int(v[4]);wc.hInstance=GetModuleHandleW(nullptr);
    wc.hIcon=get<HICON>(v[6],Kind::icon,true);wc.hCursor=get<HCURSOR>(v[7],Kind::cursor,true);wc.hbrBackground=brush(v[8]);wc.lpszClassName=c->native.c_str();wc.hIconSm=get<HICON>(v[11],Kind::icon,true);
    c->atom=RegisterClassExA(&wc);if(!c->atom){p.set_error(GetLastError());return 0;}classes.emplace(name,c);return c->atom;
}
U32 Gui::get_class_long(Args a) {
    const auto window=message_window(a[0]);
    const int index=signed32(a[1]);
    if(index==GCLP_WNDPROC || index==GCLP_HMODULE || index==GCLP_MENUNAME) {
        const auto found=windows.find(a[0]);
        if(found==windows.end() || !found->second->klass) {
            p.set_error(ERROR_NOT_SUPPORTED);
            return 0;
        }
        const auto& registered=*found->second->klass;
        if(index==GCLP_WNDPROC)return registered.procedure;
        if(index==GCLP_HMODULE)return registered.instance;
        return 0; // Registered guest class menus are currently unsupported.
    }
    const auto last_error=::GetLastError();
    ::SetLastError(ERROR_SUCCESS);
    const bool pointer=index==GCLP_HCURSOR || index==GCLP_HICON || index==GCLP_HICONSM ||
                       index==GCLP_HBRBACKGROUND;
    const ULONG_PTR value=pointer?::GetClassLongPtrA(window,index) : ::GetClassLongA(window,index);
    const auto error=::GetLastError();
    ::SetLastError(last_error);
    if(!value) {
        if(error)p.set_error(error);
        return 0;
    }
    switch(index) {
    case GCLP_HCURSOR:return token(Kind::cursor,value);
    case GCLP_HICON:case GCLP_HICONSM:return token(Kind::icon,value);
    case GCLP_HBRBACKGROUND:
        if(value<=COLOR_MENUBAR+1)return U32(value);
        return store_gdi_object(reinterpret_cast<HGDIOBJ>(value));
    default:return U32(value);
    }
}


U32 Gui::create_window(Args a){
    if(!class_instance(a[10]))unsupported("foreign module window creation");
    const bool child=(a[3]&WS_CHILD)!=0;
    if(a[9] && !child)unsupported("window menus are not implemented");
    // For a child, hMenu is an integer control ID, never a native handle.
    const auto menu=child?reinterpret_cast<HMENU>(signed_param(a[9])):nullptr;
    auto c=klass(a[1]);auto w=std::make_shared<Window>();w->gui=this;w->klass=c;w->procedure=c->procedure;std::copy(a.begin(),a.end(),w->create.begin());w->title=a[2]?p.read_string(a[2]):"";
    w->owner_thread=p.current_guest_thread_id();
    auto parent=hwnd(a[8],true);w->id=token(Kind::window,1,0,false,false);windows.emplace(w->id,w);creating.push_back(w);
    HWND handle=CreateWindowExA(a[0],c->native.c_str(),w->title.c_str(),a[3],signed32(a[4]),signed32(a[5]),signed32(a[6]),signed32(a[7]),parent,menu,GetModuleHandleW(nullptr),w.get());
    const auto error=GetLastError();creating.pop_back();
    if(!handle){windows.erase(w->id);handles.erase(w->id);if(w->native)window_owners.erase(w->native);p.set_error(error);check();return 0;}
    w->native=handle;w->alive=true;w->counted=true;++created;handles.at(w->id).native=reinterpret_cast<std::uintptr_t>(handle);check();return w->id;
}
U32 Gui::default_window(Args a){
    auto h=hwnd(a[0]);
    for(auto it=frames.rbegin();it!=frames.rend();++it){auto& f=**it;if(f.w->id==a[0] && f.message==a[1] && f.wp==a[2] && f.lp==a[3]){
        f.to_native();const auto result=DefWindowProcA(h,f.message,f.native_w,f.native_l);f.to_guest();
        if(f.message==WM_GETTEXT && f.wp){const auto size=std::min<std::size_t>(std::uint64_t(result32(result))+1,f.wp);p.memory.copy_in(f.lp,std::span(reinterpret_cast<const std::uint8_t*>(f.native_l),size));}
        if(a[1]==WM_GETICON || a[1]==WM_SETICON)return token(Kind::icon,std::uintptr_t(result));return result32(result);
    }}
    if(!scalar_message(a[1]) || (a[1]==WM_TIMER && a[3]))unsupported("DefWindowProc with an untracked pointer/handle payload");
    return result32(DefWindowProcA(h,a[1],a[2],signed_param(a[3])));
}
U32 Gui::send_message(Args a,bool post){
    const auto h=hwnd(a[0]);if(!scalar_message(a[1]) || (a[1]==WM_TIMER && a[3]))unsupported("Send/PostMessage requires a supported scalar payload");
    if(post)return native_bool(PostMessageA(h,a[1],a[2],signed_param(a[3])));
    return result32(SendMessageA(h,a[1],a[2],signed_param(a[3])));
}
void Gui::write_message(U32 at,const MSG& m){
    if(!scalar_message(m.message) || (m.message==WM_TIMER && m.lParam))unsupported("queued message contains unsupported native data: "+hex(m.message));
    // Legacy public MSG32 is 28 bytes. Host-private lPrivate is not exposed.
    std::array<U32,7> v{};
    try{v={window_token(m.hwnd),m.message,scalar(m.wParam),scalar(std::uintptr_t(m.lParam)),m.time,U32(m.pt.x),U32(m.pt.y)};}
    catch(const GuestFault&){throw;}
    catch(const std::runtime_error& e){unsupported("queued message "+hex(m.message)+": "+e.what());}
    p.memory.check(at,28,Memory::Write);for(unsigned i=0;i<7;++i)p.memory.store(at+4*i,v[i],32);
}
MSG Gui::read_message(U32 at){
    p.memory.check(at,28,Memory::Read);std::array<U32,7> v{};for(unsigned i=0;i<7;++i)v[i]=p.memory.load(at+4*i,32);
    if(!scalar_message(v[1]) || (v[1]==WM_TIMER && v[3]))unsupported("guest MSG contains unimplemented pointer semantics");
    MSG m{};m.hwnd=hwnd(v[0],true);m.message=v[1];m.wParam=v[2];m.lParam=signed_param(v[3]);m.time=v[4];m.pt={signed32(v[5]),signed32(v[6])};return m;
}
U32 Gui::peek_message(Args a,bool blocking){
    p.memory.check(a[0],28,Memory::Write);auto filter=a[1]==0xffffffffu?reinterpret_cast<HWND>(-1):hwnd(a[1],true);MSG m{};
    constexpr UINT wm_internal_0060=0x0060u,wm_systimer=0x0118u;
    const auto consume_host_queued=[&](MSG& msg,bool removed) -> bool {
        if(msg.message!=wm_internal_0060 && msg.message!=wm_systimer &&
           !(msg.message==WM_TIMER && msg.lParam))return false;
        if(!removed) {
            MSG discard{};
            ::PeekMessageA(&discard,msg.hwnd,msg.message,msg.message,PM_REMOVE);
        }
        ++host_only;host_only_ids.insert(msg.message);
        ::DispatchMessageA(&msg);
        check();
        return true;
    };
    for(;;) {
        if(blocking) {
            while(p.has_pending_io()) {
                p.poll_async_io();
                if(p.exited())return 0;
                if(PeekMessageA(&m,filter,a[2],a[3],PM_REMOVE)) {
                    check();
                    if(consume_host_queued(m,true))continue;
                    write_message(a[0],m);
                    return m.message!=WM_QUIT;
                }
                check();
                // The native mixer cannot run guest callbacks or post guest
                // pointers. Wake briefly so the guest scheduler can do both.
                if(p.has_pending_io())MsgWaitForMultipleObjectsEx(0,nullptr,1,QS_ALLINPUT,0);
            }
        }
        const auto value=blocking?GetMessageA(&m,filter,a[2],a[3]):PeekMessageA(&m,filter,a[2],a[3],a[4]);
        const auto error=GetLastError();check();
        if(value==-1){p.set_error(error);return 0xffffffffu;}
        if(value && consume_host_queued(m,blocking || (a[4]&PM_REMOVE)!=0))continue;
        if(value || blocking)write_message(a[0],m);
        return U32(value);
    }
}
U32 Gui::paint_begin(Args a){
    auto h=hwnd(a[0]);p.memory.check(a[1],64,Memory::Write);const auto key=std::pair{a[0],a[1]};if(paints.contains(key))unsupported("nested BeginPaint at the same guest structure");
    PAINTSTRUCT ps{};auto native=BeginPaint(h,&ps);const auto error=GetLastError();check();if(!native){p.set_error(error);return 0;}
    const auto id=token(Kind::paint_dc,reinterpret_cast<std::uintptr_t>(native),a[0],false,false);paints.emplace(key,Paint{h,ps,id});
    std::array<std::uint8_t,64> blank{};p.memory.copy_in(a[1],blank);p.memory.store(a[1],id,32);p.memory.store(a[1]+4,U32(ps.fErase),32);p.memory.copy_in(a[1]+8,std::span(reinterpret_cast<const std::uint8_t*>(&ps.rcPaint),16));p.memory.store(a[1]+24,U32(ps.fRestore),32);p.memory.store(a[1]+28,U32(ps.fIncUpdate),32);return id;
}
U32 Gui::paint_end(Args a){
    auto it=paints.find({a[0],a[1]});if(it==paints.end()){p.set_error(87);return 0;}p.memory.check(a[1],64,Memory::Read);
    if(p.memory.load(a[1],32)!=it->second.dc){p.set_error(6);return 0;}const auto value=EndPaint(it->second.native,&it->second.ps);handles.erase(it->second.dc);paints.erase(it);return native_bool(value);
}
void Gui::shutdown() noexcept {
    if(stopping)return;stopping=true;
    // Never execute guest callbacks during destruction, particularly after a
    // guest fault. OS objects are unwound before Process destroys guest memory.
    if(GetCurrentThreadId()!=thread)return;
    for(auto& [key,paint]:paints)EndPaint(paint.native,&paint.ps);paints.clear();
    if(current_gl)wglMakeCurrent(nullptr,nullptr);current_gl=current_dc=0;
    for(const auto& [id,h]:handles)if(h.kind==Kind::gl)wglDeleteContext(reinterpret_cast<HGLRC>(h.native));
    for(const auto& [id,h]:handles)if(h.kind==Kind::memory_dc || h.kind==Kind::display_dc)DeleteDC(reinterpret_cast<HDC>(h.native));
    for(const auto& [id,h]:handles)if(h.kind==Kind::dc){auto it=windows.find(h.owner);if(it!=windows.end() || !h.owner)for(unsigned n=0;n<h.references;++n)ReleaseDC(it==windows.end()?nullptr:it->second->native,reinterpret_cast<HDC>(h.native));}
    for(auto& [id,w]:windows)if(w->alive){DestroyWindow(w->native);window_owners.erase(w->native);}windows.clear();
    for(const auto& [name,c]:classes)UnregisterClassA(c->native.c_str(),GetModuleHandleW(nullptr));classes.clear();
    for(const auto& [id,h]:handles)if(h.owned &&
        (h.kind==Kind::gdi || h.kind==Kind::brush || h.kind==Kind::region))
        DeleteObject(reinterpret_cast<HGDIOBJ>(h.native));
    for(const auto& [id,pixels]:dib_pixels) {
        (void)id;
        try {p.memory.release(pixels);}catch(...) {}
    }
    dib_pixels.clear();
    for(const auto& [id,h]:handles)if(h.owned) {
        (void)id;
        if(h.kind==Kind::icon)DestroyIcon(reinterpret_cast<HICON>(h.native));
        if(h.kind==Kind::cursor)DestroyCursor(reinterpret_cast<HCURSOR>(h.native));
    }
    handles.clear();
    shared_images.clear();
    if(quit_posted){MSG m{};PeekMessageA(&m,nullptr,WM_QUIT,WM_QUIT,PM_REMOVE);}
    if(active_gui==this)active_gui=nullptr;
}

namespace {
class DialogTemplate {
    Process& p_;
    U32 address_{};
    std::span<const std::uint8_t> resource_;
    std::vector<std::uint8_t> bytes_;
    static constexpr std::size_t limit=64*1024;

    [[noreturn]] void invalid() const {throw InvalidHandle{ERROR_INVALID_DATA};}
    void take(std::size_t count) {
        const auto at=bytes_.size();
        if(count>limit-at || (!address_ && at+count>resource_.size()) ||
           std::uint64_t(address_)+at+count>0x100000000ull)invalid();
        bytes_.resize(at+count);
        const auto buffer=std::span(bytes_).subspan(at,count);
        if(address_)p_.memory.copy_out(address_+U32(at),buffer);
        else std::copy_n(resource_.begin()+at,count,buffer.begin());
    }

    U32 word() {
        const auto at=bytes_.size();
        take(2);
        return U32(bytes_[at]) | U32(bytes_[at+1])<<8;
    }

    U32 dword() {
        const auto lo=word();
        return lo | word()<<16;
    }

    ResourceName name() {
        const auto head=word();
        if(head==0xffff)return std::uint16_t(word());
        std::u16string value;
        for(auto current=head;current;current=word())value+=char16_t(current);
        return value;
    }

    static bool empty(const ResourceName& value) {
        const auto* text=std::get_if<std::u16string>(&value);
        return text && text->empty();
    }

    static U32 control(ResourceName value) {
        if(const auto* id=std::get_if<std::uint16_t>(&value)) {
            if(*id>=0x80 && *id<=0x85)return *id;
        } else {
            auto& text=std::get<std::u16string>(value);
            for(auto& c:text)if(c>=u'a' && c<=u'z')c-=u'a'-u'A';
            constexpr std::array<std::u16string_view,6> names{
                u"BUTTON",u"EDIT",u"STATIC",u"LISTBOX",u"SCROLLBAR",u"COMBOBOX",
            };
            for(unsigned i=0;i<names.size();++i)if(text==names[i])return 0x80+i;
        }
        throw InvalidHandle{ERROR_NOT_SUPPORTED};
    }

public:
    DialogTemplate(Process& p,U32 address,std::span<const std::uint8_t> resource)
        :p_(p),address_(address),resource_(resource) {}

    std::vector<std::uint8_t> parse() {
        if(address_&3)throw InvalidHandle{ERROR_INVALID_PARAMETER};
        const auto first=dword();
        const bool extended=(first>>16)==0xffff;
        U32 style=first;
        if(extended) {
            if((first&0xffff)!=1)invalid();
            take(8); // help ID and extended window style
            style=dword();
        } else take(4); // extended window style
        const auto items=word();
        if(items>512)invalid();
        take(8); // x, y, cx, cy
        if(!empty(name()))throw InvalidHandle{ERROR_NOT_SUPPORTED}; // Guest menu resources.
        const auto dialog_class=name();
        if(!empty(dialog_class) && dialog_class!=ResourceName{std::u16string(u"#32770")})
            throw InvalidHandle{ERROR_NOT_SUPPORTED};
        if(!std::holds_alternative<std::u16string>(name()))invalid();
        if(style&DS_SETFONT) {
            take(extended?6:2);
            if(!std::holds_alternative<std::u16string>(name()))invalid();
        }
        for(U32 item=0;item<items;++item) {
            take((4-bytes_.size()%4)%4);
            if(extended)take(8); // help ID and extended window style
            const auto item_style=dword();
            if(!extended)take(4); // extended window style
            take(extended?12:10); // coordinates and control ID
            const auto kind=control(name());
            if(!std::holds_alternative<std::u16string>(name()) || word()!=0)
                throw InvalidHandle{ERROR_NOT_SUPPORTED}; // Image resources or creation data.
            switch(kind) {
            case 0x80:
                if((item_style&BS_TYPEMASK)==BS_OWNERDRAW || (item_style&(BS_ICON|BS_BITMAP)))
                    throw InvalidHandle{ERROR_NOT_SUPPORTED};
                break;
            case 0x82:
                if(const auto type=item_style&SS_TYPEMASK;
                   type==SS_ICON || type==SS_BITMAP || type==SS_ENHMETAFILE || type==SS_OWNERDRAW)
                    throw InvalidHandle{ERROR_NOT_SUPPORTED};
                break;
            case 0x83:
                if(item_style&(LBS_OWNERDRAWFIXED|LBS_OWNERDRAWVARIABLE))
                    throw InvalidHandle{ERROR_NOT_SUPPORTED};
                break;
            case 0x85:
                if(item_style&(CBS_OWNERDRAWFIXED|CBS_OWNERDRAWVARIABLE))
                    throw InvalidHandle{ERROR_NOT_SUPPORTED};
                break;
            }
        }
        return std::move(bytes_);
    }
};

ResourceName dialog_resource_name(Process& p,U32 id) {
    if(id<=UINT16_MAX)return std::uint16_t(id);
    const auto text=p.read_string(id,4096);
    if(text.size()>1 && text[0]=='#') {
        U32 value=0;
        bool number=true;
        for(char c:std::string_view(text).substr(1)) {
            if(c<'0' || c>'9' || (value=value*10+unsigned(c-'0'))>UINT16_MAX){number=false;break;}
        }
        if(number)return std::uint16_t(value);
    }
    const auto count=::MultiByteToWideChar(CP_ACP,0,text.c_str(),-1,nullptr,0);
    if(!count)throw InvalidHandle{::GetLastError()};
    std::wstring wide(std::size_t(count),L'\0');
    if(!::MultiByteToWideChar(CP_ACP,0,text.c_str(),-1,wide.data(),count))
        throw InvalidHandle{::GetLastError()};
    wide.pop_back();
    return std::u16string(wide.begin(),wide.end());
}
}

U32 Gui::dialog_child_token(HWND child) {
    std::shared_ptr<Window> dialog;
    auto parent=::GetAncestor(child,GA_PARENT);
    for(unsigned depth=0;parent && depth<64;++depth) {
        const auto found=window_owners.find(parent);
        if(found!=window_owners.end()) {
            auto candidate=found->second.lock();
            if(candidate && candidate->gui==this && candidate->dialog && candidate->alive) {
                dialog=std::move(candidate);
                break;
            }
        }
        parent=::GetAncestor(parent,GA_PARENT);
    }
    if(!dialog || !::IsChild(dialog->native,child))return 0;
    auto window=std::make_shared<Window>();
    window->gui=this;
    window->native=child;
    window->alive=true;
    window->counted=true;
    window->dialog_parent=dialog->id;
    window->owner_thread=dialog->owner_thread;
    window->id=token(Kind::window,reinterpret_cast<std::uintptr_t>(child),dialog->id,false,false);
    windows.emplace(window->id,window);
    window_owners[child]=window;
    ++created;
    return window->id;
}

void Gui::forget_dialog_window(const std::shared_ptr<Window>& window) {
    const auto mark=[&](const std::shared_ptr<Window>& entry) {
        if(!entry->alive)return;
        window_owners.erase(entry->native);
        entry->alive=false;
        clipboard_window_destroyed(entry->id);
        if(entry->counted)++destroyed;
    };
    for(const auto& [id,child]:windows)if(child->dialog_parent==window->id)mark(child);
    mark(window);
}

INT_PTR CALLBACK Gui::dialog_procedure(HWND native,UINT message,WPARAM wp,LPARAM lp) noexcept {
    std::shared_ptr<Window> window;
    try {
        if(const auto owner=window_owners.find(native);owner!=window_owners.end())
            window=owner->second.lock();
        if(!window && !dialog_creating.empty() && !dialog_creating.back()->native) {
            window=dialog_creating.back();
            window_owners[native]=window;
            window->native=native;
            window->alive=true;
            window->counted=true;
            auto& g=*window->gui;
            g.handles.at(window->id).native=reinterpret_cast<std::uintptr_t>(native);
            ++g.created;
        }
        if(!window)return FALSE;
        auto& g=*window->gui;
        if(g.stopping || g.failure || g.p.exited() || !window->procedure) {
            if(message==WM_NCDESTROY)g.forget_dialog_window(window);
            return FALSE;
        }

        const auto callback=[&](U32 guest_w,U32 guest_l) {
            const std::array<U32,4> arguments{window->id,message,guest_w,guest_l};
            ++g.callbacks;
            return g.p.callback(window->procedure,arguments);
        };
        U32 result{};
        switch(message) {
        case WM_INITDIALOG:
            result=callback(g.window_token(reinterpret_cast<HWND>(wp)),window->dialog_parameter);
            break;
        case WM_SETFONT:
            result=callback(g.store_gdi_object(reinterpret_cast<HFONT>(wp)),scalar(std::uintptr_t(lp)));
            break;
        case WM_GETFONT: {
            const auto font=callback(0,0);
            return font?reinterpret_cast<INT_PTR>(g.gdi_object(font)):FALSE;
        }
        case WM_CTLCOLORMSGBOX: case WM_CTLCOLOREDIT: case WM_CTLCOLORLISTBOX:
        case WM_CTLCOLORBTN: case WM_CTLCOLORDLG: case WM_CTLCOLORSCROLLBAR: case WM_CTLCOLORSTATIC: {
            const auto context=g.token(Kind::borrowed_dc,wp,0,false,false);
            U32 brush{};
            try {brush=callback(context,g.window_token(reinterpret_cast<HWND>(lp)));}
            catch(...) {g.handles.erase(context);throw;}
            g.handles.erase(context);
            return brush?reinterpret_cast<INT_PTR>(g.gdi_object(brush)):FALSE;
        }
        default: {
            switch(message) {
            case WM_COMMAND:case WM_GETMINMAXINFO:case WM_WINDOWPOSCHANGING:case WM_WINDOWPOSCHANGED:
            case WM_NCCALCSIZE:case WM_STYLECHANGING:case WM_STYLECHANGED:case WM_SIZING:case WM_MOVING:
            case WM_SETTEXT:case WM_GETTEXT:case WM_SETCURSOR:case WM_SETFOCUS:case WM_KILLFOCUS:
            case WM_CONTEXTMENU:case WM_ACTIVATE:case WM_CAPTURECHANGED:case WM_NCACTIVATE:
            case WM_ERASEBKGND:case WM_NCPAINT:case WM_PARENTNOTIFY:case WM_SETICON:case WM_GETICON:
                break;
            default:
                if(!scalar_message(message) || (message==WM_TIMER && lp))return FALSE;
                break;
            }
            Frame frame(g,window,message,wp,lp);
            result=callback(frame.wp,frame.lp);
            frame.to_native();
            if(message==WM_GETTEXT && result && frame.wp) {
                const auto count=std::min<std::uint64_t>(
                    std::uint64_t(result32(::GetWindowLongPtrA(native,DWLP_MSGRESULT)))+1,frame.wp);
                const auto text=read_bytes(g.p,frame.lp,std::size_t(count));
                std::copy(text.begin(),text.end(),reinterpret_cast<std::uint8_t*>(lp));
            }
            if(message==WM_GETICON || message==WM_SETICON)
                return reinterpret_cast<INT_PTR>(g.get<HICON>(result,Kind::icon,true));
            break;
        }
        }
        if(message==WM_NCDESTROY)g.forget_dialog_window(window);
        else if(g.p.exited() && window->modal_dialog)::EndDialog(native,0);
        return INT_PTR(signed32(result));
    } catch(...) {
        if(window) {
            auto& g=*window->gui;
            if(!g.failure)g.failure=std::current_exception();
            if(message==WM_NCDESTROY)g.forget_dialog_window(window);
            else if(window->modal_dialog)::EndDialog(native,0);
        }
        return FALSE;
    }
}

U32 Gui::create_dialog(Args a,bool resource,bool modal) {
    if(a[0] && a[0]!=p.image_base)throw InvalidHandle{ERROR_INVALID_HANDLE};
    if(a[3])p.memory.check(a[3],1,Memory::Execute);
    auto parent=hwnd(a[2],true);
    std::span<const std::uint8_t> payload;
    if(resource) {
        const auto& image=p.source_image();
        const ResourceName type=std::uint16_t(5); // RT_DIALOG
        const auto entry=find_resource(image,type,dialog_resource_name(p,a[1]));
        if(!entry)throw InvalidHandle{ERROR_RESOURCE_NAME_NOT_FOUND};
        payload=resource_bytes(image,*entry);
    } else if(!a[1])throw InvalidHandle{ERROR_INVALID_PARAMETER};
    auto bytes=DialogTemplate(p,resource?0:a[1],payload).parse();

    auto window=std::make_shared<Window>();
    window->gui=this;
    window->procedure=a[3];
    window->dialog=true;
    window->modal_dialog=modal;
    window->dialog_parameter=a[4];
    window->owner_thread=p.current_guest_thread_id();
    window->create[10]=a[0]?a[0]:p.image_base;
    window->id=token(Kind::window,1,0,false,false);
    windows.emplace(window->id,window);
    dialog_creating.push_back(window);
    const auto instance=::GetModuleHandleW(nullptr);
    const auto* native_template=reinterpret_cast<const DLGTEMPLATE*>(bytes.data());
    const DWORD prior=::GetLastError();
    const DWORD incoming=p.cpu.fs_valid?p.memory.load(p.cpu.fs_base+0x34,32):p.last_error;
    ::SetLastError(incoming);
    INT_PTR result{};
    if(modal)result=::DialogBoxIndirectParamA(instance,native_template,parent,dialog_procedure,0);
    else result=reinterpret_cast<INT_PTR>(
        ::CreateDialogIndirectParamA(instance,native_template,parent,dialog_procedure,0));
    const auto error=::GetLastError();
    ::SetLastError(prior);
    dialog_creating.pop_back();

    if(modal || !result || failure || p.exited() || !window->alive) {
        if(window->alive && window->native)::DestroyWindow(window->native);
        forget_dialog_window(window);
        for(auto it=windows.begin();it!=windows.end();) {
            if(it->first==window->id || it->second->dialog_parent==window->id) {
                handles.erase(it->first);
                it=windows.erase(it);
            } else ++it;
        }
    }
    if(error!=incoming)p.set_error(error);
    check();
    return modal?result32(result):result && window->alive?window->id:0u;
}

void Gui::install_dialogs() {
    constexpr char library[]="user32.dll";
    api(library,"CreateDialogIndirectParamA",5,[this](Args a){return create_dialog(a,false,false);});
    api(library,"CreateDialogParamA",5,[this](Args a){return create_dialog(a,true,false);});
    api(library,"DialogBoxIndirectParamA",5,[this](Args a){return create_dialog(a,false,true);},0xffffffffu);
    api(library,"EndDialog",2,[this](Args a)->U32{
        const auto window=hwnd(a[0]);
        if(!windows.at(a[0])->modal_dialog)throw InvalidHandle{ERROR_INVALID_WINDOW_HANDLE};
        return native_bool(::EndDialog(window,signed_param(a[1])));
    });
    api(library,"IsDialogMessageA",2,[this](Args a)->U32{
        const auto window=hwnd(a[0]);
        auto message=read_message(a[1]);
        const auto before=message;
        const auto result=::IsDialogMessageA(window,&message);
        const auto error=::GetLastError();
        check();
        if(message.hwnd!=before.hwnd || message.message!=before.message ||
           message.wParam!=before.wParam || message.lParam!=before.lParam ||
           message.time!=before.time || message.pt.x!=before.pt.x || message.pt.y!=before.pt.y)
            write_message(a[1],message);
        if(!result && error)p.set_error(error);
        return U32(result);
    });
}

} // namespace wr::gui_runtime
#endif
