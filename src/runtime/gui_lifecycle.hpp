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
