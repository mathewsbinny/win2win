U32 Gui::load_image(Args a) {
    const auto module=a[0], name_address=a[1], type=a[2], flags=a[5];
    const auto width=signed32(a[3]),height=signed32(a[4]);
    const bool file=(flags&LR_LOADFROMFILE)!=0, shared=(flags&LR_SHARED)!=0;
    if(type!=IMAGE_BITMAP && type!=IMAGE_ICON && type!=IMAGE_CURSOR) {
        p.set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    HANDLE image{};
    if(file) {
        if(module || shared || name_address<=UINT16_MAX) {
            p.set_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        const auto path=resolve_ansi_guest_path(p,name_address);
        image=::LoadImageW(nullptr,path.c_str(),type,width,height,flags);
    } else if(!module) {
        const auto name=name_address<=UINT16_MAX?std::string{}:p.read_string(name_address);
        image=::LoadImageA(nullptr,name_address<=UINT16_MAX?MAKEINTRESOURCEA(name_address):name.c_str(),
                          type,width,height,flags);
    } else if(module!=p.image_base) {
        unsupported("LoadImageA from arbitrary guest modules is not supported");
    }

    std::optional<std::tuple<U32,U32,ResourceName>> cache_key;
    if(module && !file) {
        ResourceName name=std::uint16_t(name_address);
        if(name_address>UINT16_MAX) {
            const auto text=p.read_string(name_address,4096);
            const auto size=::MultiByteToWideChar(CP_ACP,0,text.c_str(),-1,nullptr,0);
            if(!size){p.set_error(::GetLastError());return 0;}
            std::wstring wide(std::size_t(size),L'\0');
            if(!::MultiByteToWideChar(CP_ACP,0,text.c_str(),-1,wide.data(),size)) {
                p.set_error(::GetLastError());
                return 0;
            }
            wide.pop_back();
            name=std::u16string(wide.begin(),wide.end());
        }

        if(shared) {
            cache_key.emplace(type,module,name);
            if(const auto existing=shared_images.find(*cache_key);existing!=shared_images.end())
                return existing->second;
        }
        image=type==IMAGE_BITMAP?load_resource_bitmap(name,width,height,flags)
              :load_resource_icon(name,type==IMAGE_ICON,width,height,flags);
    }
    if(!image){p.set_error(::GetLastError());return 0;}

    const bool owned=module || !shared;

    const auto kind=type==IMAGE_ICON?Kind::icon:Kind::cursor;
    U32 id{};
    if(type==IMAGE_BITMAP)id=store_gdi_object(image,owned);
    else {
        try {id=token(kind,reinterpret_cast<std::uintptr_t>(image),0,owned);}
        catch(...) {
            if(owned) {
                if(kind==Kind::icon)::DestroyIcon(static_cast<HICON>(image));
                else ::DestroyCursor(static_cast<HCURSOR>(image));
            }
            throw;
        }
    }
    if(cache_key)shared_images.emplace(std::move(*cache_key),id);
    return id;
}

HANDLE Gui::load_resource_icon(const ResourceName& name,bool icon,int width,int height,U32 flags) {
    constexpr U32 supported=LR_SHARED|LR_DEFAULTSIZE|LR_MONOCHROME|LR_VGACOLOR;
    if(flags&~supported)unsupported("unsupported embedded icon or cursor creation flags");
    const auto& image=p.source_image();
    const auto group=find_resource(image,std::uint16_t(icon?14:12),name);
    if(!group){::SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);return nullptr;}
    const auto directory=resource_bytes(image,*group);
    if(directory.size()<6)unsupported("short group icon or cursor resource");
    const auto word=[&](unsigned at){return unsigned(directory[at])|(unsigned(directory[at+1])<<8);};
    const auto count=word(4);
    if(word(0) || word(2)!=(icon?1u:2u) || !count || count>256 || directory.size()!=6+std::size_t(count)*14)
        unsupported("invalid group icon or cursor directory");
    if(flags&LR_DEFAULTSIZE) {
        if(!width)width=::GetSystemMetrics(icon?SM_CXICON:SM_CXCURSOR);
        if(!height)height=::GetSystemMetrics(icon?SM_CYICON:SM_CYCURSOR);
    }
    std::vector<std::uint8_t> group_bytes(directory.begin(),directory.end());
    const auto id=::LookupIconIdFromDirectoryEx(group_bytes.data(),icon,width,height,flags&~LR_SHARED);
    const auto item=find_resource(image,std::uint16_t(icon?3:1),std::uint16_t(id),group->language);
    if(!item){::SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);return nullptr;}
    const auto payload=resource_bytes(image,*item);
    if(payload.empty()){::SetLastError(ERROR_INVALID_DATA);return nullptr;}
    std::vector<std::uint8_t> copied(payload.begin(),payload.end());
    return ::CreateIconFromResourceEx(copied.data(),DWORD(copied.size()),icon,0x30000,width,height,flags&~LR_SHARED);
}

HBITMAP Gui::load_resource_bitmap(const ResourceName& name,int width,int height,U32 flags) {
    if(flags&~LR_MONOCHROME)unsupported("unsupported embedded bitmap creation flags");
    const auto& image=p.source_image();
    const auto resource=find_resource(image,std::uint16_t(2),name);
    if(!resource){::SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);return nullptr;}
    const auto data=resource_bytes(image,*resource);
    BITMAPINFOHEADER header{};
    if(data.size()<sizeof(header)){::SetLastError(ERROR_INVALID_DATA);return nullptr;}
    std::memcpy(&header,data.data(),sizeof(header));
    const auto bits=header.biBitCount;
    if(header.biSize!=sizeof(header) || header.biWidth<=0 || !header.biHeight || header.biPlanes!=1 ||
       (bits!=1 && bits!=4 && bits!=8 && bits!=16 && bits!=24 && bits!=32) ||
       (header.biCompression!=BI_RGB && header.biCompression!=BI_BITFIELDS) ||
       (header.biCompression==BI_BITFIELDS && bits!=16 && bits!=32)) {
        ::SetLastError(ERROR_INVALID_DATA);
        return nullptr;
    }

    const auto rows=std::uint64_t(header.biHeight<0?-std::int64_t(header.biHeight):header.biHeight);
    const auto stride=((std::uint64_t(header.biWidth)*bits+31)/32)*4;
    const auto colors=header.biClrUsed?header.biClrUsed:bits<=8?(1u<<bits):0;
    const unsigned masks=header.biCompression==BI_BITFIELDS?3:0;
    const auto offset=sizeof(header)+(std::uint64_t(colors)+masks)*4;
    if(colors>256 || (bits<=8 && colors>(1u<<bits)) || offset>data.size() ||
       rows>(data.size()-offset)/stride) {
        ::SetLastError(ERROR_INVALID_DATA);
        return nullptr;
    }

    const auto device=::GetDC(nullptr);
    if(!device)return nullptr;
    const auto info=reinterpret_cast<const BITMAPINFO*>(data.data());
    const auto pixels=data.data()+offset;
    if(!width && !height && !flags) {
        const auto bitmap=::CreateDIBitmap(device,&header,CBM_INIT,pixels,info,DIB_RGB_COLORS);
        const auto error=::GetLastError();
        ::ReleaseDC(nullptr,device);
        if(!bitmap)::SetLastError(error);
        return bitmap;
    }

    const auto target_width=width?width:header.biWidth;
    const auto target_height=height?height:int(rows);
    const auto bitmap=(flags&LR_MONOCHROME)?::CreateBitmap(target_width,target_height,1,1,nullptr)
        : ::CreateCompatibleBitmap(device,target_width,target_height);
    const auto context=bitmap?::CreateCompatibleDC(device):nullptr;
    const auto previous=context?::SelectObject(context,bitmap):nullptr;
    bool done=false;
    if(previous && previous!=HGDI_ERROR) {
        ::SetStretchBltMode(context,COLORONCOLOR);
        const auto copied=::StretchDIBits(context,0,0,target_width,target_height,0,0,
            header.biWidth,int(rows),pixels,info,DIB_RGB_COLORS,SRCCOPY);
        done=copied!=0 && copied!=GDI_ERROR;
        ::SelectObject(context,previous);
    }
    const auto error=::GetLastError();
    if(context)::DeleteDC(context);
    if(!done && bitmap)::DeleteObject(bitmap);
    ::ReleaseDC(nullptr,device);
    if(!done)::SetLastError(error);
    return done?bitmap:nullptr;
}
