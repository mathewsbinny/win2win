void Gui::install(){
    auto user=[&](const char* name,unsigned count,std::function<U32(Args)> f,U32 bad=0){api("user32.dll",name,count,std::move(f),bad);};
    auto gdi=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("gdi32.dll",name,count,std::move(f));};
    auto gl=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("opengl32.dll",name,count,[this,f=std::move(f)](Args a){ensure_gl();return f(a);});};
    auto wgl=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("opengl32.dll",name,count,std::move(f));};
    const auto native_message=[this](auto&& operation){
        const auto guest_error=p.cpu.fs_valid?p.memory.load(p.cpu.fs_base+0x34,32):p.last_error;
        const auto previous_host_error=::GetLastError();
        ::SetLastError(guest_error);
        const auto result=operation();
        const auto error=::GetLastError();
        ::SetLastError(previous_host_error);
        if(!result || error!=guest_error)p.set_error(error);
        return U32(result);
    };
    user("MessageBoxA",4,[this,native_message](Args a){
        const auto owner=hwnd(a[0],true);
        if(a[3]&(MB_DEFAULT_DESKTOP_ONLY|MB_SERVICE_NOTIFICATION))
            unsupported("MessageBoxA desktop switching is not implemented");
        if(a[3]&MB_HELP)unsupported("MessageBoxA help notifications are not implemented");
        const auto text=a[1]?p.read_string(a[1]):std::string{};
        const auto caption=a[2]?p.read_string(a[2]):std::string{};
        return native_message([&]{
            return ::MessageBoxA(owner,a[1]?text.c_str():nullptr,a[2]?caption.c_str():nullptr,a[3]);
        });
    });
    user("MessageBeep",1,[native_message](Args a){return native_message([&]{return ::MessageBeep(a[0]);});});
    user("SystemParametersInfoA",4,[this,native_message](Args a)->U32{
        const auto action=a[0], parameter=a[1], output=a[2];
        std::size_t size;
        bool sized=false;
        switch(action) {
        case SPI_GETWORKAREA: size=sizeof(RECT);break;
        case SPI_GETMOUSE: size=3*sizeof(int);break;
        case SPI_GETICONTITLELOGFONT: size=sizeof(LOGFONTA);break;
        case SPI_GETANIMATION: size=sizeof(ANIMATIONINFO);sized=true;break;
        case SPI_GETNONCLIENTMETRICS: size=sizeof(NONCLIENTMETRICSA);sized=true;break;
        case SPI_GETICONMETRICS: size=sizeof(ICONMETRICSA);sized=true;break;
        case SPI_GETMINIMIZEDMETRICS: size=sizeof(MINIMIZEDMETRICS);sized=true;break;
        case SPI_GETMOUSESPEED:
        case SPI_GETMOUSETRAILS:
        case SPI_GETMOUSEHOVERHEIGHT:
        case SPI_GETMOUSEHOVERWIDTH:
        case SPI_GETMOUSEHOVERTIME:
        case SPI_GETKEYBOARDDELAY:
        case SPI_GETKEYBOARDSPEED:
        case SPI_GETBEEP:
        case SPI_GETSCREENSAVEACTIVE:
        case SPI_GETSCREENSAVETIMEOUT:
        case SPI_GETSCREENSAVERRUNNING:
        case SPI_GETDRAGFULLWINDOWS:
        case SPI_GETSHOWSOUNDS:
        case SPI_GETWHEELSCROLLLINES:
        case SPI_GETFOREGROUNDLOCKTIMEOUT:
        case SPI_GETICONTITLEWRAP:
            size=sizeof(DWORD);break;
        default:
            p.set_error(ERROR_NOT_SUPPORTED);
            return 0;
        }
        if(!output){p.set_error(ERROR_NOACCESS);return 0;}
        if(action==SPI_GETICONTITLELOGFONT && parameter>size)return 0;
        if(sized) {
            const auto supplied=p.memory.load(output,32);
            constexpr auto old_nonclient_size=offsetof(NONCLIENTMETRICSA,iPaddedBorderWidth);
            if(action==SPI_GETNONCLIENTMETRICS && supplied==old_nonclient_size)size=old_nonclient_size;
            if(supplied!=size || parameter>size)return 0;
        }
        alignas(NONCLIENTMETRICSA) std::array<std::uint8_t,sizeof(NONCLIENTMETRICSA)> storage{};
        const auto bytes=std::span(storage).first(size);
        p.memory.check(output,size,Memory::Write);
        // A failed SPI_GETANIMATION may still write iMinAnimate.
        // Seed the scratch record so partial writes preserve all other bytes.
        p.memory.copy_out(output,bytes);
        const auto result=native_message([&]{
            return ::SystemParametersInfoA(action,parameter,storage.data(),a[3]);
        });
        p.memory.copy_in(output,bytes);
        return result;
    });
    user("LoadIconA",2,[this](Args a){
        return load_image(std::array<U32,6>{a[0],a[1],IMAGE_ICON,0,0,LR_SHARED|LR_DEFAULTSIZE});
    });
    user("LoadBitmapA",2,[this](Args a){
        return load_image(std::array<U32,6>{a[0],a[1],IMAGE_BITMAP,0,0,0});
    });
    user("LoadImageA",6,[this](Args a){return load_image(a);});
    user("DestroyIcon",1,[this](Args a){
        const auto icon=get<HICON>(a[0],Kind::icon);
        if(!handles.at(a[0]).owned)unsupported("DestroyIcon requires a caller-owned icon");
        for(const auto& [key,id]:shared_images) {
            (void)key;
            if(id==a[0])unsupported("DestroyIcon requires a caller-owned icon");
        }
        const auto result=::DestroyIcon(icon);
        if(result)handles.erase(a[0]);
        return native_bool(result);
    });

    user("LoadCursorA",2,[this](Args a){
        return load_image(std::array<U32,6>{a[0],a[1],IMAGE_CURSOR,0,0,LR_SHARED|LR_DEFAULTSIZE});
    });
    user("SetCursor",1,[this](Args a){return token(Kind::cursor,reinterpret_cast<std::uintptr_t>(SetCursor(get<HCURSOR>(a[0],Kind::cursor,true))));});
    user("DestroyCursor",1,[this](Args a){
        const auto cursor=get<HCURSOR>(a[0],Kind::cursor);
        for(const auto& [key,id]:shared_images) {
            (void)key;
            if(id==a[0])unsupported("DestroyCursor requires a caller-owned cursor");
        }
        const auto result=::DestroyCursor(cursor);
        if(result)handles.erase(a[0]);
        return native_bool(result);
    });
    user("ShowCursor",1,[](Args a){return U32(ShowCursor(a[0]!=0));});
    user("ChangeDisplaySettingsA",2,[this](Args a){return change_display_settings(a);});
    user("EnumDisplaySettingsA",3,[this](Args a){return enum_display_settings(a);});
    user("GetSystemMetrics",1,[this](Args a){return screen_metric(signed32(a[0]));});
    user("GetKeyState",1,[](Args a){return U32(std::int32_t(GetKeyState(signed32(a[0]))));});
    user("GetAsyncKeyState",1,[](Args a){return U32(std::int32_t(GetAsyncKeyState(signed32(a[0]))));});
    user("GetKeyboardState",1,[this](Args a){
        p.memory.check(a[0],256,Memory::Write);
        std::array<BYTE,256> keys{};
        const auto value=::GetKeyboardState(keys.data());
        if(value)p.memory.copy_in(a[0],keys);
        return native_bool(value);
    });
    user("GetKeyNameTextA",3,[this](Args a){
        const auto size=signed32(a[2]);
        if(size<=0)return 0u;
        if(size>4096)unsupported("GetKeyNameTextA exceeds text bound");
        const auto capacity=std::size_t(size);
        p.memory.check(a[1],capacity,Memory::Write);
        std::vector<char> buffer(capacity);
        const auto length=::GetKeyNameTextA(LONG(signed32(a[0])),buffer.data(),size);
        if(length>0) {
            const auto written=std::min<std::size_t>(std::size_t(size),std::size_t(length)+1);
            p.memory.copy_in(a[1],std::span(reinterpret_cast<const std::uint8_t*>(buffer.data()),written));
        } else {
            p.set_error(::GetLastError());
        }
        return U32(length);
    });
    user("MapVirtualKeyA",2,[](Args a){return ::MapVirtualKeyA(a[0],a[1]);});
    user("ToAscii",5,[this](Args a){
        std::array<BYTE,256> keys{};
        if(a[2])p.memory.copy_out(a[2],keys);
        WORD characters{};
        const auto result=::ToAscii(a[0],a[1],a[2]?keys.data():nullptr,&characters,a[4]);
        if(result)p.memory.store(a[3],characters,result==2?16:8);
        return U32(result);
    });
    user("GetDesktopWindow",0,[this](Args){return window_token(::GetDesktopWindow());});
    user("FindWindowA",2,[this](Args a){
        const auto title=a[1]?p.read_string(a[1]):std::string{};
        const auto* native_title=a[1]?title.c_str():nullptr;
        if(a[0]<=0xffff)
            return window_token(::FindWindowA(a[0]?MAKEINTRESOURCEA(a[0]):nullptr,native_title));

        const auto name=p.read_string(a[0],256);
        for(const auto& [logical,registered]:classes) {
            if(::CompareStringA(LOCALE_INVARIANT,NORM_IGNORECASE,logical.c_str(),-1,name.c_str(),-1)!=CSTR_EQUAL)
                continue;
            if(const auto result=::FindWindowA(registered->native.c_str(),native_title))
                return window_token(result);
        }
        return window_token(::FindWindowA(name.c_str(),native_title));
    });
    for(bool parent:{true,false})user(parent?"GetParent":"GetWindow",parent?1:2,[this,parent](Args a){
        const auto window=message_window(a[0]);
        ::SetLastError(ERROR_SUCCESS);
        const auto result=parent ? ::GetParent(window) : ::GetWindow(window,a[1]);
        const auto error=::GetLastError();
        if(!result && error)p.set_error(error);
        return window_token(result);
    });
    user("GetTopWindow",1,[this](Args a){
        const auto parent=message_window(a[0]);
        const auto old_error=::GetLastError();
        ::SetLastError(ERROR_SUCCESS);
        const auto result=::GetTopWindow(parent);
        const auto error=::GetLastError();
        ::SetLastError(old_error);
        if(!result && error)p.set_error(error);
        return window_token(result);
    });
    user("IsIconic",1,[this,native_message](Args a){
        const auto window=message_window(a[0]);
        return native_message([&]{return ::IsIconic(window);});
    });
    user("IsWindowVisible",1,[this](Args a){
        const auto it=handles.find(a[0]);
        return U32(it!=handles.end() &&
            (it->second.kind==Kind::window || it->second.kind==Kind::foreign_window) &&
            ::IsWindowVisible(reinterpret_cast<HWND>(it->second.native)));
    });
    // Both pointer-free structures use identical x86 and x64 Windows layouts.
    // Forward the caller's size so USER32 can apply its native size/error rules.
    const auto window_record=[this]<class Record,std::size_t Size>(Args a,BOOL(WINAPI* read)(HWND,Record*)) {
        static_assert(sizeof(Record)==Size);
        const auto window=message_window(a[0]);
        p.memory.check(a[1],Size,Memory::Write);
        Record record{};
        const auto guest_size=p.memory.load(a[1],32);
        std::memcpy(&record,&guest_size,sizeof(guest_size));
        ::SetLastError(ERROR_SUCCESS);
        const auto result=read(window,&record);
        const auto error=::GetLastError();
        if(result)p.memory.copy_in(a[1],std::span(reinterpret_cast<const std::uint8_t*>(&record),Size));
        if(error)p.set_error(error);
        return U32(result);
    };
    user("GetWindowThreadProcessId",2,[this](Args a){
        const auto window=message_window(a[0]);
        const auto owned=windows.find(a[0]);
        DWORD process_id=Process::guest_process_id;
        DWORD thread_id{};
        if(owned!=windows.end() && window)thread_id=owned->second->owner_thread;
        else {
            thread_id=::GetWindowThreadProcessId(window,a[1]?&process_id:nullptr);
            if(!thread_id){p.set_error(::GetLastError());return 0u;}
        }
        if(a[1])p.memory.store(a[1],process_id,32);
        return U32(thread_id);
    });
    user("GetWindowInfo",2,[window_record](Args a){
        return window_record.template operator()<WINDOWINFO,60>(a,::GetWindowInfo);
    });
    user("GetWindowPlacement",2,[window_record](Args a){
        return window_record.template operator()<WINDOWPLACEMENT,44>(a,::GetWindowPlacement);
    });
    user("GetWindowTextA",3,[this](Args a){
        const auto max=signed32(a[2]);
        if(!max)return 0u;
        if(max>32768)unsupported("GetWindowTextA exceeds the window callback text bound");
        if(max<0) {
            p.memory.store(a[1],0,8);
            if(!::IsWindow(message_window(a[0])))p.set_error(ERROR_INVALID_WINDOW_HANDLE);
            return 0u;
        }
        const auto capacity=std::size_t(max);
        p.memory.check(a[1],capacity,Memory::Write);
        HWND window{};
        try {window=message_window(a[0]);}
        catch(const InvalidHandle&) {
            // Win32 clears the first character for invalid HWND and nonzero count.
            p.memory.store(a[1],0,8);
            throw;
        }
        std::vector<std::uint8_t> text(capacity);
        ::SetLastError(ERROR_SUCCESS);
        const auto result=::GetWindowTextA(window,reinterpret_cast<char*>(text.data()),max);
        const auto error=::GetLastError();
        check();
        const auto written=std::min(capacity,std::size_t(std::max(result,0))+1);
        p.memory.copy_in(a[1],std::span(text).first(written));
        if(!result && error)p.set_error(error);
        return U32(result);
    });
    user("SetWindowTextA",2,[this](Args a){
        const auto window=hwnd(a[0]);
        const auto title=a[1]?p.read_string(a[1]):std::string{};
        return native_bool(::SetWindowTextA(window,a[1]?title.c_str():nullptr));
    });
    user("GetDlgItem",2,[this](Args a){
        const auto parent=hwnd(a[0],true);
        ::SetLastError(ERROR_SUCCESS);
        const auto item=::GetDlgItem(parent,signed32(a[1]));
        if(!item)if(const auto error=::GetLastError())p.set_error(error);
        return window_token(item);
    });
    const auto read_item_text=[this]<class Char>(Args a,UINT(WINAPI* read)(HWND,int,Char*,int)){
        const auto maximum=signed32(a[3]);
        if(maximum<0 || maximum>32768)unsupported("dialog item text exceeds the window callback text bound");
        const auto units=std::size_t(maximum);
        p.memory.check(a[2],units*sizeof(Char),Memory::Write);
        HWND parent{};
        try {parent=hwnd(a[0],true);}
        catch(const InvalidHandle&) {
            if(units)p.memory.store(a[2],0,8*sizeof(Char));
            throw;
        }
        std::vector<Char> text(units);
        ::SetLastError(ERROR_SUCCESS);
        const auto result=read(parent,signed32(a[1]),units?text.data():nullptr,maximum);
        const auto error=::GetLastError();
        check();
        if(units) {
            const auto written=std::min(units,std::size_t(result)+1)*sizeof(Char);
            p.memory.copy_in(a[2],std::span(reinterpret_cast<const std::uint8_t*>(text.data()),written));
        }
        if(error)p.set_error(error);
        return U32(result);
    };
    user("GetDlgItemTextA",4,[read_item_text](Args a){return read_item_text(a,::GetDlgItemTextA);});
    user("GetDlgItemTextW",4,[read_item_text](Args a){return read_item_text(a,::GetDlgItemTextW);});
    user("SetDlgItemTextA",3,[this](Args a){
        const auto parent=hwnd(a[0],true);
        const auto text=a[2]?p.read_string(a[2]):std::string{};
        ::SetLastError(ERROR_SUCCESS);
        const auto result=::SetDlgItemTextA(parent,signed32(a[1]),a[2]?text.c_str():nullptr);
        const auto error=::GetLastError();
        check();
        if(!result && error)p.set_error(error);
        return U32(result);
    });
    user("MoveWindow",6,[this](Args a){
        return native_bool(::MoveWindow(hwnd(a[0]),signed32(a[1]),signed32(a[2]),
            signed32(a[3]),signed32(a[4]),a[5]!=0));
    });
    user("MapWindowPoints",4,[this](Args a){
        const auto from=message_window(a[0]),to=message_window(a[1]);
        constexpr std::size_t point_bytes=8;
        static_assert(sizeof(POINT)==point_bytes);
        if(a[3]>1024*1024/point_bytes)unsupported("MapWindowPoints exceeds the point staging limit");
        std::vector<POINT> points(a[3]);
        const auto size=points.size()*point_bytes;
        if(size) {
            p.memory.check(a[2],size,Memory::Read|Memory::Write);
            p.memory.copy_out(a[2],std::span(reinterpret_cast<std::uint8_t*>(points.data()),size));
        }
        ::SetLastError(ERROR_SUCCESS);
        const auto result=::MapWindowPoints(from,to,points.data(),a[3]);
        const auto error=::GetLastError();
        if(!result && error){p.set_error(error);return 0u;}
        if(size)p.memory.copy_in(a[2],std::span(reinterpret_cast<const std::uint8_t*>(points.data()),size));
        return U32(result);
    });
    user("GetSysColor",1,[](Args a){return U32(::GetSysColor(signed32(a[0])));});
    user("GetSysColorBrush",1,[this](Args a){
        return store_gdi_object(::GetSysColorBrush(signed32(a[0])));
    });
    user("RegisterClassA",1,[this](Args a){return register_class(a,false);});
    user("RegisterClassExA",1,[this](Args a){return register_class(a);});
    user("GetClassLongA",2,[this](Args a){return get_class_long(a);});
    user("UnregisterClassA",2,[this](Args a){if(!class_instance(a[1]))unsupported("foreign class instance");auto c=klass(a[0]);auto value=UnregisterClassA(c->native.c_str(),GetModuleHandleW(nullptr));if(value)classes.erase(c->logical);return native_bool(value);});
    user("CreateWindowExA",12,[this](Args a){return create_window(a);});
    user("DestroyWindow",1,[this](Args a){
        const auto parent=hwnd(a[0]);
        const auto within=[&](U32 id){
            if(id==a[0])return true;
            const auto found=windows.find(id);
            return found!=windows.end() && found->second->alive && ::IsChild(parent,found->second->native);
        };
        for(const auto& [id,handle]:handles)if(handle.kind==Kind::gl){
            const auto device=handles.find(handle.owner);
            if(device!=handles.end() && within(device->second.owner))
                unsupported("destroy window after releasing its OpenGL contexts");
        }
        for(const auto& [key,value]:paints)
            if(within(key.first))unsupported("destroy window with active BeginPaint");
        const auto value=::DestroyWindow(parent);
        if(!value)return native_bool(value);
        // USER32 destroys descendant windows along with their parent. Retire
        // their guest tokens as well, before their native HWNDs can be reused.
        for(auto it=windows.begin();it!=windows.end();) {
            if(it->first==a[0] || (it->second->counted && !it->second->alive)){
                window_owners.erase(it->second->native);
                handles.erase(it->first);
                it=windows.erase(it);
            } else ++it;
        }
        return U32(value);
    });
    user("IsWindow",1,[this](Args a){auto it=handles.find(a[0]);return U32(it!=handles.end() && (it->second.kind==Kind::window || it->second.kind==Kind::foreign_window) && IsWindow(reinterpret_cast<HWND>(it->second.native)));});
    user("ShowWindow",2,[this](Args a){return U32(ShowWindow(hwnd(a[0]),signed32(a[1])));});
    user("UpdateWindow",1,[this](Args a){return native_bool(UpdateWindow(hwnd(a[0])));});
    user("CloseWindow",1,[this](Args a){return native_bool(::CloseWindow(hwnd(a[0])));});
    user("RedrawWindow",4,[this](Args a){
        const auto window=hwnd(a[0],true);
        const auto region=get<HRGN>(a[2],Kind::region,true);
        RECT rect{};
        if(a[1] && !region)
            p.memory.copy_out(a[1],std::span(reinterpret_cast<std::uint8_t*>(&rect),sizeof(rect)));
        return native_bool(::RedrawWindow(window,a[1] && !region?&rect:nullptr,region,a[3]));
    });
    user("EnableWindow",2,[this](Args a){return U32(EnableWindow(hwnd(a[0]),a[1]!=0));});
    user("SetWindowPos",7,[this](Args a){return native_bool(SetWindowPos(hwnd(a[0]),zorder(a[1]),signed32(a[2]),signed32(a[3]),signed32(a[4]),signed32(a[5]),a[6]));});
    user("GetClientRect",2,[this](Args a){p.memory.check(a[1],16,Memory::Write);RECT rect{};const auto value=GetClientRect(hwnd(a[0]),&rect);if(value)p.memory.copy_in(a[1],std::span(reinterpret_cast<const std::uint8_t*>(&rect),16));return native_bool(value);});
    user("GetWindowRect",2,[this](Args a){p.memory.check(a[1],16,Memory::Write);RECT rect{};const auto value=GetWindowRect(hwnd(a[0]),&rect);if(value)p.memory.copy_in(a[1],std::span(reinterpret_cast<const std::uint8_t*>(&rect),16));return native_bool(value);});
    user("AdjustWindowRectEx",4,[this](Args a){p.memory.check(a[0],16,Memory::Read|Memory::Write);RECT rect{};auto bytes=read_bytes(p,a[0],16);std::copy(bytes.begin(),bytes.end(),reinterpret_cast<std::uint8_t*>(&rect));const auto value=AdjustWindowRectEx(&rect,a[1],a[2]!=0,a[3]);if(value)p.memory.copy_in(a[0],std::span(reinterpret_cast<const std::uint8_t*>(&rect),16));return native_bool(value);});
    user("DefWindowProcA",4,[this](Args a){return default_window(a);});
    user("CallWindowProcA",5,[this](Args a){if(!a[0])unsupported("null guest window procedure");return p.callback(a[0],a.subspan(1));});
    user("SendMessageA",4,[this](Args a){return send_message(a,false);});
    user("PostMessageA",4,[this](Args a){return send_message(a,true);});
    user("PostQuitMessage",1,[this](Args a){PostQuitMessage(signed32(a[0]));quit_posted=true;return 0u;});
    user("PeekMessageA",5,[this](Args a){return peek_message(a,false);});
    user("GetMessageA",4,[this](Args a){return peek_message(a,true);},0xffffffffu);
    user("TranslateMessage",1,[this](Args a){auto m=read_message(a[0]);return U32(TranslateMessage(&m));});
    user("DispatchMessageA",1,[this](Args a){auto m=read_message(a[0]);++dispatched;return result32(DispatchMessageA(&m));});
    user("GetForegroundWindow",0,[this](Args){return window_token(GetForegroundWindow());});
    user("GetActiveWindow",0,[this](Args){return window_token(GetActiveWindow());});
    user("SetActiveWindow",1,[this](Args a){
        const auto window=hwnd(a[0],true);
        ::SetLastError(ERROR_SUCCESS);
        const auto previous=::SetActiveWindow(window);
        const auto error=::GetLastError();
        if(!previous && error)p.set_error(error);
        return window_token(previous);
    });
    user("SetForegroundWindow",1,[this](Args a){return U32(::SetForegroundWindow(hwnd(a[0])));});
    user("GetFocus",0,[this](Args){return window_token(GetFocus());});
    user("SetFocus",1,[this](Args a){return window_token(SetFocus(hwnd(a[0],true)));});
    user("GetCapture",0,[this](Args){return window_token(::GetCapture());});
    user("SetCapture",1,[this](Args a){return window_token(::SetCapture(hwnd(a[0])));});
    user("ReleaseCapture",0,[this](Args){return native_bool(::ReleaseCapture());});
    user("TrackMouseEvent",1,[this](Args a)->U32{
        p.memory.check(a[0],16,Memory::Read|Memory::Write);
        const auto cb_size=p.memory.load(a[0],32);
        if(cb_size!=16) {
            p.set_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        TRACKMOUSEEVENT tme{};
        tme.cbSize=sizeof(tme);
        tme.dwFlags=p.memory.load(a[0]+4,32);
        const auto guest_window=p.memory.load(a[0]+8,32);
        tme.hwndTrack=hwnd(guest_window,true);
        tme.dwHoverTime=p.memory.load(a[0]+12,32);
        const auto value=::TrackMouseEvent(&tme);
        if(value && (tme.dwFlags&TME_QUERY)) {
            p.memory.store(a[0]+4,tme.dwFlags,32);
            p.memory.store(a[0]+8,window_token(tme.hwndTrack),32);
            p.memory.store(a[0]+12,tme.dwHoverTime,32);
        }
        return native_bool(value);
    });
    user("GetWindowLongA",2,[this](Args a){
        const auto h=hwnd(a[0]);
        const auto w=windows.at(a[0]);
        const int index=signed32(a[1]);
        if(w->dialog) {
            if(index==0)return result32(::GetWindowLongPtrA(h,DWLP_MSGRESULT));
            if(index==4)return w->procedure;
            if(index==8)return w->dialog_user;
        }
        if(index==GWLP_WNDPROC && w->klass)return w->procedure;
        if(index==GWLP_USERDATA)return w->user_data;
        if(index==GWLP_HINSTANCE)return w->create[10];
        if(index==GWL_STYLE || index==GWL_EXSTYLE || index==-12 ||
           (w->klass && index>=0 && U32(index)+4<=w->klass->extra))
            return U32(::GetWindowLongA(h,index));
        unsupported("GetWindowLong index not modelled");
    });
    user("SetWindowLongA",3,[this](Args a){
        const auto h=hwnd(a[0]);
        const auto w=windows.at(a[0]);
        const int index=signed32(a[1]);
        if(w->dialog) {
            if(index==0)return result32(::SetWindowLongPtrA(h,DWLP_MSGRESULT,signed_param(a[2])));
            if(index==4) {
                if(a[2])p.memory.check(a[2],1,Memory::Execute);
                return std::exchange(w->procedure,a[2]);
            }
            if(index==8)return std::exchange(w->dialog_user,a[2]);
        }
        if(index==GWLP_WNDPROC && w->klass) {
            p.memory.check(a[2],1,Memory::Execute);
            return std::exchange(w->procedure,a[2]);
        }
        if(index==GWLP_USERDATA)return std::exchange(w->user_data,a[2]);
        if(index==GWL_STYLE || index==GWL_EXSTYLE || index==-12 ||
           (w->klass && index>=0 && U32(index)+4<=w->klass->extra))
            return U32(::SetWindowLongA(h,index,LONG(signed32(a[2]))));
        unsupported("SetWindowLong index not modelled");
    });
    user("BeginPaint",2,[this](Args a){return paint_begin(a);});
    user("EndPaint",2,[this](Args a){return paint_end(a);});
    user("InvalidateRect",3,[this](Args a){auto h=hwnd(a[0]);RECT r{};RECT* ptr=nullptr;if(a[1]){auto b=read_bytes(p,a[1],16);std::copy(b.begin(),b.end(),reinterpret_cast<std::uint8_t*>(&r));ptr=&r;}return native_bool(InvalidateRect(h,ptr,a[2]!=0));});
    user("FillRect",3,[this](Args a){auto d=dc(a[0]);auto b=read_bytes(p,a[1],16);RECT r{};std::copy(b.begin(),b.end(),reinterpret_cast<std::uint8_t*>(&r));return U32(FillRect(d,&r,brush(a[2])));});
    user("FrameRect",3,[this](Args a){
        const auto device=dc(a[0]);
        RECT rect{};
        p.memory.copy_out(a[1],std::span(reinterpret_cast<std::uint8_t*>(&rect),sizeof(rect)));
        return U32(::FrameRect(device,&rect,brush(a[2])));
    });
    user("InvertRect",2,[this](Args a){
        const auto device=dc(a[0]);
        RECT rect{};
        p.memory.copy_out(a[1],std::span(reinterpret_cast<std::uint8_t*>(&rect),sizeof(rect)));
        return U32(::InvertRect(device,&rect));
    });
    user("DrawIconEx",9,[this](Args a){
        const auto device=dc(a[0]);
        const auto item=handles.find(a[3]);
        if(item==handles.end() || (item->second.kind!=Kind::icon && item->second.kind!=Kind::cursor))
            throw InvalidHandle{ERROR_INVALID_CURSOR_HANDLE};
        return native_bool(::DrawIconEx(device,signed32(a[1]),signed32(a[2]),
            reinterpret_cast<HICON>(item->second.native),signed32(a[4]),signed32(a[5]),a[6],
            brush(a[7]),a[8]));
    });
    user("DrawTextExA",6,[this](Args a){return draw_text_ex(a);});
    user("GetDC",1,[this](Args a){auto h=hwnd(a[0],true);auto d=GetDC(h);if(!d){p.set_error(GetLastError());return 0u;}for(auto& [id,entry]:handles)if(entry.kind==Kind::dc && entry.native==reinterpret_cast<std::uintptr_t>(d) && entry.owner==a[0]){++entry.references;return id;}return token(Kind::dc,reinterpret_cast<std::uintptr_t>(d),a[0]);});
    user("ReleaseDC",2,[this](Args a){auto h=hwnd(a[0],true);auto d=get<HDC>(a[1],Kind::dc);auto& entry=handles.at(a[1]);if(entry.owner!=a[0])throw InvalidHandle{6};for(const auto& [id,v]:handles)if(v.kind==Kind::gl && v.owner==a[1])unsupported("ReleaseDC with a live OpenGL context");auto value=ReleaseDC(h,d);if(value && --entry.references==0)handles.erase(a[1]);return U32(value);});
    user("ClipCursor",1,[this](Args a)->U32{
        if(!a[0]) {
            cursor_clip.reset();
            return 1;
        }
        const auto at=a[0];
        p.memory.check(at,16,Memory::Read);
        const RECT rect{signed32(p.memory.load(at,32)),signed32(p.memory.load(at+4,32)),
                        signed32(p.memory.load(at+8,32)),signed32(p.memory.load(at+12,32))};
        if(rect.left>=rect.right || rect.top>=rect.bottom) {
            p.set_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        cursor_clip=rect;
        return 1;
    });
    user("GetClipCursor",1,[this](Args a)->U32{
        p.memory.check(a[0],16,Memory::Write);
        const auto left=signed32(screen_metric(SM_XVIRTUALSCREEN)), top=signed32(screen_metric(SM_YVIRTUALSCREEN));
        const auto rect=cursor_clip.value_or(RECT{left,top,left+signed32(screen_metric(SM_CXVIRTUALSCREEN)),
                                                 top+signed32(screen_metric(SM_CYVIRTUALSCREEN))});
        p.memory.store(a[0],U32(rect.left),32);
        p.memory.store(a[0]+4,U32(rect.top),32);
        p.memory.store(a[0]+8,U32(rect.right),32);
        p.memory.store(a[0]+12,U32(rect.bottom),32);
        return 1;
    });
    user("GetCursorPos",1,[this](Args a){
        p.memory.check(a[0],8,Memory::Write);
        POINT point{};
        const auto value=::GetCursorPos(&point);
        if(value) {
            // Apply confinement to reported guest coordinates without moving the system cursor.
            if(cursor_clip) {
                point.x=std::clamp(point.x,cursor_clip->left,cursor_clip->right-1);
                point.y=std::clamp(point.y,cursor_clip->top,cursor_clip->bottom-1);
            }
            p.memory.store(a[0],U32(point.x),32);
            p.memory.store(a[0]+4,U32(point.y),32);
        }
        return native_bool(value);
    });
    user("SetCursorPos",2,[this](Args a){
        int x=signed32(a[0]),y=signed32(a[1]);
        if(cursor_clip) {
            x=std::clamp(x,int(cursor_clip->left),int(cursor_clip->right-1));
            y=std::clamp(y,int(cursor_clip->top),int(cursor_clip->bottom-1));
        }
        return native_bool(::SetCursorPos(x,y));
    });
    for(bool to_client:{true,false})user(to_client?"ScreenToClient":"ClientToScreen",2,[this,to_client](Args a){p.memory.check(a[1],8,Memory::Read|Memory::Write);POINT pt{signed32(p.memory.load(a[1],32)),signed32(p.memory.load(a[1]+4,32))};auto value=to_client?ScreenToClient(hwnd(a[0]),&pt):ClientToScreen(hwnd(a[0]),&pt);if(value){p.memory.store(a[1],U32(pt.x),32);p.memory.store(a[1]+4,U32(pt.y),32);}return native_bool(value);});
    install_clipboard();
    install_gdi();
    install_dialogs();
    install_gdiplus();
    auto pfd=[this](U32 at){PIXELFORMATDESCRIPTOR descriptor{};static_assert(sizeof(descriptor)==40);auto b=read_bytes(p,at,40);std::copy(b.begin(),b.end(),reinterpret_cast<std::uint8_t*>(&descriptor));return descriptor;};
    gdi("ChoosePixelFormat",2,[this,pfd](Args a){auto descriptor=pfd(a[1]);const auto result=ChoosePixelFormat(dc(a[0]),&descriptor);if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("SetPixelFormat",3,[this,pfd](Args a){auto descriptor=pfd(a[2]);return native_bool(SetPixelFormat(dc(a[0]),signed32(a[1]),&descriptor));});
    gdi("GetPixelFormat",1,[this](Args a){const auto result=GetPixelFormat(dc(a[0]));if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("DescribePixelFormat",4,[this](Args a){if(a[3] && a[2]!=40)unsupported("DescribePixelFormat requires the 40-byte guest descriptor");if(a[3])p.memory.check(a[3],40,Memory::Write);PIXELFORMATDESCRIPTOR d{};const auto result=DescribePixelFormat(dc(a[0]),signed32(a[1]),a[3]?40:0,a[3]?&d:nullptr);if(result && a[3])p.memory.copy_in(a[3],std::span(reinterpret_cast<const std::uint8_t*>(&d),40));if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("SwapBuffers",1,[this](Args a){ensure_gl();const auto value=SwapBuffers(dc(a[0]));if(value)++swaps;return native_bool(value);});
    wgl("wglCreateContext",1,[this](Args a){auto h=get<HDC>(a[0],Kind::dc);auto context=wglCreateContext(h);if(!context){p.set_error(GetLastError());return 0u;}++contexts;return token(Kind::gl,reinterpret_cast<std::uintptr_t>(context),a[0]);});
    wgl("wglMakeCurrent",2,[this](Args a){auto context=get<HGLRC>(a[1],Kind::gl,true);auto h=context?get<HDC>(a[0],Kind::dc):nullptr;const auto value=wglMakeCurrent(h,context);if(value){current_gl=a[1];current_dc=a[1]?a[0]:0;}else{current_gl=current_dc=0;p.set_error(GetLastError());}return U32(value);});
    wgl("wglDeleteContext",1,[this](Args a){auto context=get<HGLRC>(a[0],Kind::gl);auto value=wglDeleteContext(context);if(value){if(current_gl==a[0])current_gl=current_dc=0;handles.erase(a[0]);for(auto it=strings.begin();it!=strings.end();)if(it->first.first==a[0]){p.memory.release(it->second);it=strings.erase(it);}else ++it;}return native_bool(value);});
    wgl("wglGetCurrentContext",0,[this](Args){return current_gl;});
    wgl("wglGetCurrentDC",0,[this](Args){return current_dc;});
    wgl("wglGetProcAddress",1,[this](Args a){
        ensure_gl();auto name=p.read_string(a[0],256);
        const auto address=reinterpret_cast<std::uintptr_t>(wglGetProcAddress(name.c_str()));
        const bool available=address>3 && address!=~std::uintptr_t(0);
        const auto host_error=available?0u:GetLastError();
        const auto target=p.lookup_export(Process::ExportLookup::wgl,"opengl32.dll",name,available);
        if(!available){p.set_error(host_error);return 0u;}
        if(!target)unsupported("driver exposes an unmodelled WGL export: "+name);
        return target; // Never expose the driver's native function pointer.
    });
    gl("glClearColor",4,[](Args a){glClearColor(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glClear",1,[](Args a){glClear(a[0]);return 0u;});
    gl("glViewport",4,[](Args a){glViewport(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]));return 0u;});
    gl("glBegin",1,[](Args a){glBegin(a[0]);return 0u;});
    gl("glEnd",0,[](Args){glEnd();return 0u;});
    gl("glColor3f",3,[](Args a){glColor3f(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glColor4f",4,[](Args a){glColor4f(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glVertex2f",2,[](Args a){glVertex2f(real32(a[0]),real32(a[1]));return 0u;});
    gl("glVertex3f",3,[](Args a){glVertex3f(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glFlush",0,[](Args){glFlush();return 0u;});gl("glFinish",0,[](Args){glFinish();return 0u;});
    gl("glGetError",0,[](Args){return U32(glGetError());});
    gl("glEnable",1,[](Args a){glEnable(a[0]);return 0u;});gl("glDisable",1,[](Args a){glDisable(a[0]);return 0u;});
    gl("glMatrixMode",1,[](Args a){glMatrixMode(a[0]);return 0u;});gl("glLoadIdentity",0,[](Args){glLoadIdentity();return 0u;});
    gl("glPushMatrix",0,[](Args){glPushMatrix();return 0u;});gl("glPopMatrix",0,[](Args){glPopMatrix();return 0u;});
    gl("glTranslatef",3,[](Args a){glTranslatef(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glRotatef",4,[](Args a){glRotatef(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glScalef",3,[](Args a){glScalef(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glPixelStorei",2,[](Args a){glPixelStorei(a[0],signed32(a[1]));return 0u;});
    gl("glReadBuffer",1,[](Args a){glReadBuffer(a[0]);return 0u;});gl("glDrawBuffer",1,[](Args a){glDrawBuffer(a[0]);return 0u;});
    gl("glGetString",1,[this](Args a){if(auto it=strings.find({current_gl,a[0]});it!=strings.end())return it->second;auto text=glGetString(a[0]);if(!text)return 0u;std::size_t n=0;while(n<32768 && text[n])++n;if(n==32768)unsupported("driver string exceeds guest limit");auto address=p.put_string(std::string(reinterpret_cast<const char*>(text),n));p.memory.protect(address,(n+1+4095)&~std::size_t(4095),Memory::Read);strings.emplace(std::pair{current_gl,a[0]},address);return address;});
    gl("glGetIntegerv",2,[this](Args a){unsigned count=1;switch(a[0]){case GL_VIEWPORT:case GL_SCISSOR_BOX:count=4;break;case GL_MAX_VIEWPORT_DIMS:count=2;break;case GL_MAX_TEXTURE_SIZE:case GL_MAX_LIGHTS:case GL_MAX_CLIP_PLANES:case GL_PACK_ALIGNMENT:case GL_UNPACK_ALIGNMENT:case GL_RED_BITS:case GL_GREEN_BITS:case GL_BLUE_BITS:case GL_ALPHA_BITS:case GL_DEPTH_BITS:case GL_STENCIL_BITS:case GL_DOUBLEBUFFER:case GL_MATRIX_MODE:case GL_READ_BUFFER:case GL_DRAW_BUFFER:break;default:unsupported("unmodelled glGetIntegerv result shape");}p.memory.check(a[1],count*4,Memory::Read|Memory::Write);std::array<GLint,4> result{};for(unsigned i=0;i<count;++i)result[i]=signed32(p.memory.load(a[1]+4*i,32));glGetIntegerv(a[0],result.data());for(unsigned i=0;i<count;++i)p.memory.store(a[1]+4*i,U32(result[i]),32);return 0u;});
    gl("glReadPixels",7,[this](Args a){
        if(a[4]!=GL_RGBA || a[5]!=GL_UNSIGNED_BYTE)unsupported("bootstrap glReadPixels supports RGBA/UNSIGNED_BYTE only");
        GLint row=0,skip_rows=0,skip_pixels=0,alignment=4;glGetIntegerv(GL_PACK_ALIGNMENT,&alignment);glGetIntegerv(GL_PACK_ROW_LENGTH,&row);glGetIntegerv(GL_PACK_SKIP_ROWS,&skip_rows);glGetIntegerv(GL_PACK_SKIP_PIXELS,&skip_pixels);
        if(row || skip_rows || skip_pixels)unsupported("non-default pixel pack layout is not implemented");
        if(signed32(a[2])<0 || signed32(a[3])<0){glReadPixels(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),a[4],a[5],nullptr);return 0u;}
        if(alignment!=1 && alignment!=2 && alignment!=4 && alignment!=8)unsupported("invalid driver pixel pack alignment");
        const auto row_bytes=std::uint64_t(a[2])*4;
        const auto stride=(row_bytes+unsigned(alignment)-1)&~std::uint64_t(unsigned(alignment)-1);
        const auto bytes=a[2] && a[3]?stride*(a[3]-1)+row_bytes:0;
        if(bytes>16u*1024*1024)unsupported("pixel readback exceeds bounded staging buffer");
        p.memory.check(a[6],std::size_t(bytes),Memory::Read|Memory::Write);auto buffer=read_bytes(p,a[6],std::size_t(bytes));
        glReadPixels(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),a[4],a[5],buffer.data());p.memory.copy_in(a[6],buffer);return 0u;
    });
}
