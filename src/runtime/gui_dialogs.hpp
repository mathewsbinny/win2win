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
