// Guest fullscreen modes update guest-visible state only.
namespace {
constexpr DWORD display_mode_fields=DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|
    DM_DISPLAYFLAGS|DM_DISPLAYFREQUENCY|DM_POSITION|DM_DISPLAYORIENTATION|DM_DISPLAYFIXEDOUTPUT;

constexpr WORD legacy_display_mode_size=offsetof(DEVMODEA,dmICMMethod);
static_assert(legacy_display_mode_size==124 && sizeof(DEVMODEA)==156);

bool supported_display_mode_size(U32 size) {
    return size==legacy_display_mode_size || size==sizeof(DEVMODEA);
}

std::optional<DEVMODEA> native_display_mode(DWORD selector,WORD size=sizeof(DEVMODEA)) {
    DEVMODEA result{};
    result.dmSize=size;
    if(!::EnumDisplaySettingsA(nullptr,selector,&result))return {};
    result.dmDriverExtra=0;
    return result;
}

bool same_display_mode(const DEVMODEA& left,const DEVMODEA& right) {
    return left.dmPelsWidth==right.dmPelsWidth && left.dmPelsHeight==right.dmPelsHeight &&
        left.dmBitsPerPel==right.dmBitsPerPel && left.dmDisplayFrequency==right.dmDisplayFrequency &&
        left.dmDisplayFlags==right.dmDisplayFlags;
}
}

U32 Gui::change_display_settings(Args a) {
    static_assert(sizeof(DEVMODEA)==156 && offsetof(DEVMODEA,dmSize)==36);
    constexpr U32 supported=CDS_TEST|CDS_FULLSCREEN|CDS_RESET;
    const auto flags=a[1];
    if(flags&~supported)return U32(DISP_CHANGE_BADFLAGS);
    const auto current=guest_display_mode?guest_display_mode:native_display_mode(ENUM_CURRENT_SETTINGS);
    if(!current)return U32(DISP_CHANGE_FAILED);

    std::optional<DEVMODEA> selected;
    if(!a[0]) {
        if(flags&CDS_TEST)return U32(::ChangeDisplaySettingsA(nullptr,CDS_TEST));
        selected=native_display_mode(ENUM_REGISTRY_SETTINGS);
        if(!selected)return U32(DISP_CHANGE_FAILED);
    } else {
        p.memory.check(a[0],40,Memory::Read);
        const auto size=p.memory.load(a[0]+36,16);
        if(!supported_display_mode_size(size) || p.memory.load(a[0]+38,16))
            return U32(DISP_CHANGE_BADPARAM);
        DEVMODEA request{};
        p.memory.copy_out(a[0],{reinterpret_cast<std::uint8_t*>(&request),size});
        if(request.dmFields&~display_mode_fields)return U32(DISP_CHANGE_BADPARAM);
        if((request.dmFields&DM_POSITION) && (request.dmPosition.x!=current->dmPosition.x ||
                                             request.dmPosition.y!=current->dmPosition.y))
            return U32(DISP_CHANGE_BADPARAM);
        if((request.dmFields&DM_DISPLAYORIENTATION) && request.dmDisplayOrientation!=current->dmDisplayOrientation)
            return U32(DISP_CHANGE_BADPARAM);
        if(flags&CDS_TEST) {
            // CDS_TEST is the only native ChangeDisplaySettings flag used by this runtime.
            return U32(::ChangeDisplaySettingsA(&request,CDS_TEST));
        }

        const auto width=request.dmFields&DM_PELSWIDTH?request.dmPelsWidth:current->dmPelsWidth;
        const auto height=request.dmFields&DM_PELSHEIGHT?request.dmPelsHeight:current->dmPelsHeight;
        const auto depth=request.dmFields&DM_BITSPERPEL?request.dmBitsPerPel:current->dmBitsPerPel;
        const auto frequency=request.dmFields&DM_DISPLAYFREQUENCY?request.dmDisplayFrequency:0u;
        if(!width || !height || width>0xffff || height>0xffff)return U32(DISP_CHANGE_BADMODE);
        const auto matches=[&](const DEVMODEA& mode) {
            return mode.dmPelsWidth==width && mode.dmPelsHeight==height && mode.dmBitsPerPel==depth &&
                (frequency<=1 || mode.dmDisplayFrequency==frequency) &&
                (!(request.dmFields&DM_DISPLAYFLAGS) || request.dmDisplayFlags==mode.dmDisplayFlags) &&
                (!(request.dmFields&DM_DISPLAYFIXEDOUTPUT) ||
                    request.dmDisplayFixedOutput==mode.dmDisplayFixedOutput) &&
                mode.dmDisplayOrientation==current->dmDisplayOrientation;
        };
        if(matches(*current))selected=current;
        for(DWORD index=0;!selected && index<4096;++index) {
            const auto mode=native_display_mode(index);
            if(!mode)break;
            if(matches(*mode))selected=mode;
        }
        if(!selected)return U32(DISP_CHANGE_BADMODE);
        selected->dmPosition=current->dmPosition;
    }

    const bool notify=(flags&CDS_RESET) || !same_display_mode(*current,*selected);
    const auto physical=native_display_mode(ENUM_CURRENT_SETTINGS);
    if(physical && same_display_mode(*physical,*selected))guest_display_mode.reset();
    else guest_display_mode=selected;
    if(notify) {
        std::vector<std::shared_ptr<Window>> recipients;
        for(const auto& [id,window]:windows) {
            (void)id;
            if(window->alive && !(::GetWindowLongPtrA(window->native,GWL_STYLE)&WS_CHILD))
                recipients.push_back(window);
        }
        for(const auto& window:recipients) {
            if(!window->alive || p.exited())continue;
            ::SendMessageA(window->native,WM_DISPLAYCHANGE,selected->dmBitsPerPel,
                           MAKELPARAM(selected->dmPelsWidth,selected->dmPelsHeight));
            check();
        }
    }
    return U32(DISP_CHANGE_SUCCESSFUL);
}

U32 Gui::enum_display_settings(Args a) {
    if(a[0]) {
        const auto name=p.read_string(a[0],256);
        if(::CompareStringA(LOCALE_INVARIANT,NORM_IGNORECASE,name.c_str(),-1,"\\\\.\\DISPLAY1",-1)!=CSTR_EQUAL) {
            p.set_error(ERROR_BAD_DEVICE);
            return 0;
        }
    }
    if(a[2])p.memory.check(a[2],40,Memory::Read);
    const auto size=a[2]?p.memory.load(a[2]+36,16):0u;
    if(!supported_display_mode_size(size) || p.memory.load(a[2]+38,16)) {
        p.set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto mode=(a[1]==ENUM_CURRENT_SETTINGS && guest_display_mode)?guest_display_mode:
        native_display_mode(a[1],WORD(size));
    if(!mode)return 0;
    mode->dmSize=WORD(std::min<U32>(size,mode->dmSize));
    p.memory.copy_in(a[2],{reinterpret_cast<const std::uint8_t*>(&*mode),mode->dmSize});
    return 1;
}

U32 Gui::screen_metric(int index) {
    if(guest_display_mode) {
        if(index==SM_CXSCREEN || (index==SM_CXVIRTUALSCREEN && ::GetSystemMetrics(SM_CMONITORS)==1))
            return guest_display_mode->dmPelsWidth;
        if(index==SM_CYSCREEN || (index==SM_CYVIRTUALSCREEN && ::GetSystemMetrics(SM_CMONITORS)==1))
            return guest_display_mode->dmPelsHeight;
    }
    return U32(::GetSystemMetrics(index));
}

U32 Gui::display_device_capability(Args a) {
    const auto device=dc(a[0]);
    const int index=signed32(a[1]);
    const auto kind=handles.at(a[0]).kind;
    if(guest_display_mode && (kind==Kind::dc || kind==Kind::display_dc)) {
        switch(index) {
        case HORZRES: case DESKTOPHORZRES:return guest_display_mode->dmPelsWidth;
        case VERTRES: case DESKTOPVERTRES:return guest_display_mode->dmPelsHeight;
        case BITSPIXEL:return guest_display_mode->dmBitsPerPel;
        case PLANES:return 1;
        case VREFRESH:return guest_display_mode->dmDisplayFrequency;
        default:break;
        }
    }
    return U32(::GetDeviceCaps(device,index));
}
