#include "gui_runtime.hpp"

#ifdef _WIN32
#include <algorithm>
#include "guest_path.hpp"
#include "win2win/win32_state.hpp"
#include <cstring>

namespace wr::gui_runtime {

U32 Gui::store_gdi_object(HGDIOBJ native,bool owned,U32 dc_owner) {
    if(!native)return 0;
    const auto address=reinterpret_cast<std::uintptr_t>(native);
    for(const auto& [id,entry]:handles) {
        if(entry.native==address &&
           (entry.kind==Kind::gdi || entry.kind==Kind::brush || entry.kind==Kind::region) &&
           (!entry.owner || entry.owner==dc_owner))return id;
    }
    const auto type=::GetObjectType(native);
    const auto kind=type==OBJ_BRUSH?Kind::brush:type==OBJ_REGION?Kind::region:Kind::gdi;
    const auto owner=!owned && type==OBJ_BITMAP?dc_owner:0u;
    try {return token(kind,address,owner,owned);}
    catch(...) {if(owned)::DeleteObject(native);throw;}
}

HGDIOBJ Gui::gdi_object(U32 id) {
    const auto found=handles.find(id);
    if(found==handles.end())throw InvalidHandle{6};
    const auto kind=found->second.kind;
    if(kind!=Kind::gdi && kind!=Kind::brush && kind!=Kind::region)throw InvalidHandle{6};
    return reinterpret_cast<HGDIOBJ>(found->second.native);
}

U32 Gui::create_dib_section(Args a) {
    constexpr U32 header_bytes=40;
    static_assert(sizeof(BITMAPINFOHEADER)==header_bytes);
    const auto address=a[1],output=a[3];
    if(!output){p.set_error(87);return 0;}
    p.memory.check(output,4,Memory::Write);
    if(a[4] || a[2]!=DIB_RGB_COLORS)
        unsupported("CreateDIBSection requires system-allocated storage and literal RGB colors");
    BITMAPINFOHEADER header{};
    p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&header),header_bytes));
    if(header.biSize!=header_bytes)
        unsupported("CreateDIBSection requires BITMAPINFOHEADER");
    if(header.biCompression!=BI_RGB && header.biCompression!=BI_BITFIELDS)
        unsupported("CreateDIBSection supports BI_RGB and BI_BITFIELDS");
    const auto masks=header.biCompression==BI_BITFIELDS?3u:0u;
    const auto bits=header.biBitCount;
    const auto valid_bits=bits==1 || bits==4 || bits==8 || bits==16 || bits==24 || bits==32;
    const auto fail=[&](U32 error) {
        p.memory.store(output,0,32);
        p.set_error(error);
        return 0u;
    };
    if(!valid_bits || header.biPlanes!=1 || header.biWidth<=0 || !header.biHeight ||
       (masks && bits!=16 && bits!=32))return fail(87);
    const auto width=std::uint64_t(header.biWidth);
    const auto height=std::uint64_t(header.biHeight<0?-std::int64_t(header.biHeight):header.biHeight);
    const auto row_bytes=((width*bits+31)/32)*4;
    if(height>512ull*1024*1024/row_bytes)return fail(8);
    const auto colors=header.biClrUsed?header.biClrUsed:bits<=8?1u<<bits:0u;
    if(colors>256 || (bits<=8 && colors>(1u<<bits)))return fail(87);
    const auto info=read_bytes(p,address,header_bytes+(masks+colors)*4);
    const auto device=a[0]?dc(a[0]):nullptr;
    void* native_bits=nullptr;
    const auto bitmap=::CreateDIBSection(device,reinterpret_cast<const BITMAPINFO*>(info.data()),
        DIB_RGB_COLORS,&native_bits,nullptr,0);
    if(!bitmap)return fail(GetLastError());
    if(!native_bits){::DeleteObject(bitmap);return fail(8);}
    U32 pixels=0,id=0;
    try {
        pixels=p.map_external_bytes(std::span(static_cast<std::uint8_t*>(native_bits),std::size_t(row_bytes*height)));
        if(pixels) {
            id=token(Kind::gdi,reinterpret_cast<std::uintptr_t>(bitmap),0,true,false);
            dib_pixels.emplace(id,pixels);
        }
    } catch(...) {
        if(id)handles.erase(id);
        if(pixels)p.memory.release(pixels);
        ::DeleteObject(bitmap);
        throw;
    }
    if(!pixels){::DeleteObject(bitmap);return fail(8);}
    p.memory.store(output,pixels,32);
    return id;
}

U32 Gui::get_dib_bits(Args a) {
    constexpr auto header_size=sizeof(BITMAPINFOHEADER);
    static_assert(header_size==40);
    const auto out=a[5];
    const auto bitmap=reinterpret_cast<HBITMAP>(gdi_object(a[1]));
    const auto device=dc(a[0]);
    const auto fail=[&](U32 error) {
        p.set_error(error);
        return 0u;
    };
    if(::GetObjectType(bitmap)!=OBJ_BITMAP)return fail(ERROR_INVALID_HANDLE);
    if(!out || a[6]!=DIB_RGB_COLORS)return fail(ERROR_INVALID_PARAMETER);
    alignas(DWORD) std::array<std::uint8_t,header_size+3*sizeof(DWORD)+256*sizeof(RGBQUAD)> info{};
    p.memory.copy_out(out,std::span(info).first(header_size));
    BITMAPINFOHEADER requested{};
    std::memcpy(&requested,info.data(),header_size);
    if(requested.biSize!=header_size)return fail(ERROR_INVALID_PARAMETER);
    const auto bits=requested.biBitCount;
    const bool valid_bits=bits==1 || bits==4 || bits==8 || bits==16 || bits==24 || bits==32;
    const bool masks=requested.biCompression==BI_BITFIELDS;
    if((requested.biCompression!=BI_RGB && !masks) ||
       (masks && bits!=16 && bits!=32) || (a[4] && !valid_bits) ||
       (!a[4] && bits && !valid_bits) || requested.biClrUsed>256 ||
       (bits && bits<=8 && requested.biClrUsed>(1u<<bits)))
        return fail(ERROR_INVALID_PARAMETER);

    std::vector<std::uint8_t> pixels;
    std::size_t copy_size{};
    if(a[4]) {
        BITMAP shape{};
        if(!::GetObjectW(bitmap,sizeof(shape),&shape))return fail(ERROR_INVALID_HANDLE);
        if(requested.biWidth<=0 || requested.biWidth!=shape.bmWidth ||
           !requested.biHeight || requested.biPlanes!=1)
            return fail(ERROR_INVALID_PARAMETER);
        const auto stride=std::size_t((std::uint64_t(requested.biWidth)*bits+31)/32*4);
        if(a[3]>128ull*1024*1024/stride)return fail(ERROR_NOT_ENOUGH_MEMORY);
        pixels.resize(stride*a[3]);
        // A zero-row request still distinguishes a non-null destination from a query.
        if(pixels.empty())pixels.resize(1);
        const auto rows=std::uint64_t(shape.bmHeight<0?-std::int64_t(shape.bmHeight):shape.bmHeight);
        copy_size=std::size_t(std::min<std::uint64_t>(rows,a[3]))*stride;
        if(copy_size) {
            p.memory.check(a[4],copy_size,Memory::Read|Memory::Write);
            p.memory.copy_out(a[4],std::span(pixels).first(copy_size));
        }
    }
    const auto guest_error=p.cpu.fs_valid?p.memory.load(p.cpu.fs_base+0x34,32):p.last_error;
    const auto previous_error=::GetLastError();
    ::SetLastError(guest_error);
    const auto read=::GetDIBits(device,bitmap,a[2],a[3],a[4]?pixels.data():nullptr,
                                reinterpret_cast<BITMAPINFO*>(info.data()),DIB_RGB_COLORS);
    const auto error=::GetLastError();
    ::SetLastError(previous_error);
    if(!read)return fail(error);

    BITMAPINFOHEADER result{};
    std::memcpy(&result,info.data(),header_size);
    const auto returned_bits=result.biBitCount;
    // Metadata-only queries with a zero bit depth return the header alone.
    const auto colors=bits && returned_bits<=8 ? 1u<<returned_bits : 0u;
    const auto count=std::min<std::size_t>(result.biClrUsed?result.biClrUsed:colors,256);
    const bool return_masks=bits && result.biCompression==BI_BITFIELDS;
    const auto info_size=header_size+(return_masks?3*sizeof(DWORD):0)+(bits?count*sizeof(RGBQUAD):0);
    p.memory.check(out,info_size,Memory::Write);
    p.memory.copy_in(out,std::span(info).first(info_size));
    // Some same-format DIB section reads return the source width, even though all requested rows changed.
    if(copy_size)p.memory.copy_in(a[4],std::span(pixels).first(copy_size));
    if(error!=guest_error)p.set_error(error);
    return U32(read);
}


U32 Gui::store_owned_dc(HDC native,Kind kind) {
    if(!native){p.set_error(GetLastError());return 0;}
    try {return token(kind,reinterpret_cast<std::uintptr_t>(native),0,true);}
    catch(...) {::DeleteDC(native);throw;}
}

U32 Gui::create_display_dc(Args a,bool unicode) {
    const auto name=[&](U32 pointer) -> std::u16string {
        if(!pointer)return {};
        if(unicode)return p.read_wstring(pointer,256);
        const auto text=p.read_string(pointer,256);
        return std::u16string(text.begin(),text.end());
    };
    const auto driver=name(a[0]),device=name(a[1]);
    const auto is_name=[](std::u16string_view value,std::u16string_view expected) {
        if(value.size()!=expected.size())return false;
        return ::CompareStringOrdinal(reinterpret_cast<const wchar_t*>(value.data()),int(value.size()),
            reinterpret_cast<const wchar_t*>(expected.data()),int(expected.size()),TRUE)==CSTR_EQUAL;
    };
    constexpr std::u16string_view display=u"DISPLAY",primary=u"\\\\.\\DISPLAY1";
    const bool display_driver=is_name(driver,display);
    const bool primary_driver=is_name(driver,primary);
    const bool primary_device=is_name(device,primary);
    if(a[3] || !(display_driver || primary_driver || (driver.empty() && primary_device)) ||
       !(device.empty() || primary_device)) {
        p.set_error(87);
        return 0;
    }
    if(!primary_driver && !primary_device)
        return store_owned_dc(::CreateDCW(L"DISPLAY",nullptr,nullptr,nullptr),Kind::display_dc);
    for(DWORD index=0;;++index) {
        DISPLAY_DEVICEW host_device{};
        host_device.cb=sizeof(host_device);
        if(!::EnumDisplayDevicesW(nullptr,index,&host_device,0))break;
        if(host_device.StateFlags&DISPLAY_DEVICE_PRIMARY_DEVICE)
            return store_owned_dc(::CreateDCW(L"DISPLAY",host_device.DeviceName,nullptr,nullptr),Kind::display_dc);
    }
    p.set_error(87);
    return 0;
}

U32 Gui::display_escape(Args a) {
    const auto native=dc(a[0]);
    const auto code=signed32(a[1]),input_size=signed32(a[2]),output_size=signed32(a[4]);
    if(code!=QUERYESCSUPPORT && code!=GETTECHNOLOGY && code!=GETSCALINGFACTOR) {
        p.set_error(50);
        return 0;
    }
    if(input_size<0 || input_size>65536 || output_size<0 || output_size>65536 ||
       (input_size && !a[3]) || (output_size && !a[5])) {
        p.set_error(87);
        return 0;
    }
    if(output_size)p.memory.check(a[5],std::size_t(output_size),Memory::Write);
    const auto input=read_bytes(p,a[3],std::size_t(input_size));
    // Some unsupported driver requests still change their output buffer.
    // Start from the guest bytes and preserve any changes made by the driver.
    auto output=read_bytes(p,a[5],std::size_t(output_size));
    SetLastError(p.last_error);
    const auto result=::ExtEscape(native,code,input_size,
        input_size?reinterpret_cast<const char*>(input.data()):nullptr,output_size,
        output_size?reinterpret_cast<char*>(output.data()):nullptr);
    const auto error=GetLastError();
    if(output_size)p.memory.copy_in(a[5],output);
    if(error!=p.last_error)p.set_error(error);
    return U32(result);
}

template<class Char>
std::basic_string<Char> read_gdi_text(Process& process,U32 at,int count) {
    std::basic_string<Char> text(std::size_t(count),Char{});
    if(count)process.memory.copy_out(at,std::span(reinterpret_cast<std::uint8_t*>(text.data()),
        std::size_t(count)*sizeof(Char)));
    return text;
}

U32 Gui::read_gdi_object(Args a,bool unicode) {
    const auto object=gdi_object(a[0]);
    const auto capacity=signed32(a[1]);
    const auto output=a[2];
    const auto write=[&](std::span<const std::uint8_t> bytes) {
        if(!output)return U32(bytes.size());
        if(capacity<0 || std::size_t(capacity)<bytes.size())return 0u;
        p.memory.copy_in(output,bytes);
        return U32(bytes.size());
    };
    switch(::GetObjectType(object)) {
    case OBJ_PEN: {
        LOGPEN value{};
        static_assert(sizeof(value)==16);
        if(!::GetObjectW(object,sizeof(value),&value))return 0;
        return write(std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
    }
    case OBJ_BRUSH: {
        LOGBRUSH value{};
        if(!::GetObjectW(object,sizeof(value),&value))return 0;
        // Supported solid and stock brushes have only a scalar hatch field.
        if(value.lbStyle!=BS_SOLID && value.lbStyle!=BS_NULL && value.lbStyle!=BS_HATCHED)
            unsupported("brush representation with native pointers");
        const std::array<U32,3> guest{value.lbStyle,value.lbColor,U32(value.lbHatch)};
        return write(std::span(reinterpret_cast<const std::uint8_t*>(guest.data()),sizeof(guest)));
    }
    case OBJ_FONT: {
        if(unicode) {
            LOGFONTW value{};
            static_assert(sizeof(value)==92);
            if(!::GetObjectW(object,sizeof(value),&value))return 0;
            return write(std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
        }
        LOGFONTA value{};
        static_assert(sizeof(value)==60);
        if(!::GetObjectA(object,sizeof(value),&value))return 0;
        return write(std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
    }
    case OBJ_BITMAP: {
        DIBSECTION value{};
        const auto count=::GetObjectW(object,sizeof(value),&value);
        if(!count)return 0;
        const auto& bitmap=value.dsBm;
        const auto pixels=dib_pixels.find(a[0]);
        if(bitmap.bmBits && pixels==dib_pixels.end())unsupported("GetObject with untracked bitmap storage");
        // PE32 BITMAP and DIBSECTION use 32-bit addresses for both pointer fields.
        std::array<U32,21> guest{U32(bitmap.bmType),U32(bitmap.bmWidth),U32(bitmap.bmHeight),
            U32(bitmap.bmWidthBytes),U32(bitmap.bmPlanes)|(U32(bitmap.bmBitsPixel)<<16),
            pixels==dib_pixels.end()?0u:pixels->second};
        constexpr auto bitmap_size=24u,dib_size=84u;
        if(count==sizeof(value) && output && capacity>=int(dib_size)) {
            std::memcpy(guest.data()+6,&value.dsBmih,40);
            std::memcpy(guest.data()+16,value.dsBitfields,12);
            guest[20]=value.dsOffset;
            return write(std::span(reinterpret_cast<const std::uint8_t*>(guest.data()),dib_size));
        }
        return write(std::span(reinterpret_cast<const std::uint8_t*>(guest.data()),bitmap_size));
    }
    default:
        return 0;
    }
}

U32 Gui::draw_text_ex(Args a) {
    const auto device=dc(a[0]);
    const auto count=signed32(a[2]);
    if(count < -1){p.set_error(ERROR_INVALID_PARAMETER);return 0;}
    constexpr std::size_t limit=32768;
    std::vector<std::uint8_t> text;
    if(count==-1) {
        const auto string=p.read_string(a[1],limit);
        text.assign(string.begin(),string.end());
    } else {
        if(std::size_t(count)>limit)unsupported("DrawTextExA text exceeds staging limit");
        if(count)text=read_bytes(p,a[1],std::size_t(count));
    }

    const auto size=text.size();
    const bool modify=(a[4]&DT_MODIFYSTRING) && (a[4]&(DT_END_ELLIPSIS|DT_PATH_ELLIPSIS));
    if(modify)p.memory.check(a[1],size+5,Memory::Write);
    text.resize(size+5);
    RECT rect{};
    static_assert(sizeof(RECT)==16);
    p.memory.check(a[3],sizeof(rect),Memory::Read|Memory::Write);
    auto rectangle=std::span(reinterpret_cast<std::uint8_t*>(&rect),sizeof(rect));
    p.memory.copy_out(a[3],rectangle);
    DRAWTEXTPARAMS params{};
    static_assert(sizeof(DRAWTEXTPARAMS)==20);
    auto options=std::span(reinterpret_cast<std::uint8_t*>(&params),sizeof(params));
    if(a[5]) {
        p.memory.check(a[5],sizeof(params),Memory::Read|Memory::Write);
        p.memory.copy_out(a[5],options);
    }
    // Only copy a modified string and its terminator back. The caller's
    // extra capacity can include scratch bytes unrelated to the text.
    const auto original=modify?text:std::vector<std::uint8_t>{};
    const auto result=::DrawTextExA(device,reinterpret_cast<char*>(text.data()),count,
        &rect,a[4],a[5]?&params:nullptr);
    p.memory.copy_in(a[3],rectangle);
    if(a[5])p.memory.copy_in(a[5],options);
    if(modify && text!=original) {
        const auto end=std::find(text.begin(),text.end(),std::uint8_t{});
        if(end==text.end())unsupported("DrawTextExA returned unterminated text");
        p.memory.copy_in(a[1],std::span(text).first(std::size_t(end-text.begin())+1));
    }
    return U32(result);
}

void Gui::install_gdi() {
    const auto gdi=[&](const char* name,unsigned count,std::function<U32(Args)> handler,U32 bad=0) {
        api("gdi32.dll",name,count,std::move(handler),bad);
    };
    gdi("GetStockObject",1,[this](Args a){return store_gdi_object(::GetStockObject(signed32(a[0])));});
    gdi("CreateDCA",4,[this](Args a){return create_display_dc(a,false);});
    gdi("CreateDCW",4,[this](Args a){return create_display_dc(a,true);});
    gdi("CreateCompatibleDC",1,[this](Args a){
        return store_owned_dc(::CreateCompatibleDC(a[0]?dc(a[0]):nullptr),Kind::memory_dc);
    });
    gdi("DeleteDC",1,[this](Args a){
        const auto native=dc(a[0]);
        const auto kind=handles.at(a[0]).kind;
        if(kind!=Kind::memory_dc && kind!=Kind::display_dc)throw InvalidHandle{6};
        if(!::DeleteDC(native))return native_bool(FALSE);
        handles.erase(a[0]);
        // The initial bitmap of a memory DC is borrowed from that DC.
        for(auto entry=handles.begin();entry!=handles.end();) {
            if(entry->second.kind==Kind::gdi && entry->second.owner==a[0])entry=handles.erase(entry);
            else ++entry;
        }
        return 1u;
    });
    gdi("CreateCompatibleBitmap",3,[this](Args a){
        const auto native=dc(a[0]);
        const auto width=signed32(a[1]),height=signed32(a[2]);
        if(width<0 || height<0 || width>16384 || height>16384 ||
           std::uint64_t(width)*height>128ull*1024*1024){p.set_error(87);return 0u;}
        return store_gdi_object(::CreateCompatibleBitmap(native,width,height),true);
    });
    gdi("CreateDIBSection",6,[this](Args a){return create_dib_section(a);});
    gdi("GetDIBits",7,[this](Args a){return get_dib_bits(a);});
    gdi("CreateSolidBrush",1,[this](Args a){return store_gdi_object(::CreateSolidBrush(a[0]),true);});
    gdi("CreatePen",3,[this](Args a){return store_gdi_object(::CreatePen(signed32(a[0]),signed32(a[1]),a[2]),true);});
    gdi("CreateRectRgn",4,[this](Args a){
        return store_gdi_object(::CreateRectRgn(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3])),true);
    });
    gdi("DeleteObject",1,[this](Args a){
        const auto native=gdi_object(a[0]);
        const auto& handle=handles.at(a[0]);
        if(!handle.owned)return handle.owner?0u:1u;
        if(!::DeleteObject(native))return native_bool(FALSE);
        if(const auto pixels=dib_pixels.find(a[0]);pixels!=dib_pixels.end()) {
            p.memory.release(pixels->second);
            dib_pixels.erase(pixels);
        }
        handles.erase(a[0]);
        return 1u;
    });
    gdi("SelectObject",2,[this](Args a){
        const auto native=dc(a[0]);
        const auto object=gdi_object(a[1]);
        const auto selected=::SelectObject(native,object);
        if(handles.at(a[1]).kind==Kind::region) {
            return selected==HGDI_ERROR?0xffffffffu:U32(reinterpret_cast<std::uintptr_t>(selected));
        }
        return store_gdi_object(selected,false,a[0]);
    });
    gdi("SelectClipRgn",2,[this](Args a){
        return U32(::SelectClipRgn(dc(a[0]),get<HRGN>(a[1],Kind::region,true)));
    });
    gdi("GetObjectA",3,[this](Args a){return read_gdi_object(a,false);});
    gdi("GetObjectW",3,[this](Args a){return read_gdi_object(a,true);});
    gdi("ExtEscape",6,[this](Args a){return display_escape(a);});
    gdi("CreateFontIndirectA",1,[this](Args a){
        LOGFONTA font{};
        static_assert(sizeof(font)==60);
        p.memory.copy_out(a[0],std::span(reinterpret_cast<std::uint8_t*>(&font),sizeof(font)));
        font.lfFaceName[LF_FACESIZE-1]=0;
        return store_gdi_object(::CreateFontIndirectA(&font),true);
    });
    gdi("CreateFontIndirectW",1,[this](Args a){
        LOGFONTW font{};
        static_assert(sizeof(font)==92);
        p.memory.copy_out(a[0],std::span(reinterpret_cast<std::uint8_t*>(&font),sizeof(font)));
        font.lfFaceName[LF_FACESIZE-1]=0;
        return store_gdi_object(::CreateFontIndirectW(&font),true);
    });
    for(bool unicode:{false,true}) {
        gdi(unicode?"GetTextExtentPoint32W":"GetTextExtentPoint32A",4,[this,unicode](Args a){
            const auto count=signed32(a[2]);
            if(count<0 || count>1<<20){p.set_error(87);return 0u;}
            p.memory.check(a[3],8,Memory::Write);
            const auto device=dc(a[0]);
            SIZE extent{};
            BOOL ok;
            if(unicode) {
                const auto text=read_gdi_text<wchar_t>(p,a[1],count);
                ok=::GetTextExtentPoint32W(device,text.data(),count,&extent);
            } else {
                const auto text=read_gdi_text<char>(p,a[1],count);
                ok=::GetTextExtentPoint32A(device,text.data(),count,&extent);
            }
            if(ok) {
                p.memory.store(a[3],U32(extent.cx),32);
                p.memory.store(a[3]+4,U32(extent.cy),32);
            }
            return native_bool(ok);
        });
        gdi(unicode?"TextOutW":"TextOutA",5,[this,unicode](Args a){
            const auto count=signed32(a[4]);
            if(count<0 || count>1<<20){p.set_error(87);return 0u;}
            const auto device=dc(a[0]);
            const auto x=signed32(a[1]),y=signed32(a[2]);
            if(unicode) {
                const auto text=read_gdi_text<wchar_t>(p,a[3],count);
                return native_bool(::TextOutW(device,x,y,text.data(),count));
            }
            const auto text=read_gdi_text<char>(p,a[3],count);
            return native_bool(::TextOutA(device,x,y,text.data(),count));
        });
    }
    gdi("GdiFlush",0,[this](Args){return native_bool(::GdiFlush());});
    gdi("GetDeviceCaps",2,[this](Args a){return display_device_capability(a);});
    gdi("GetPixel",3,[this](Args a){return ::GetPixel(dc(a[0]),signed32(a[1]),signed32(a[2]));},CLR_INVALID);
    gdi("SetPixel",4,[this](Args a){
        return ::SetPixel(dc(a[0]),signed32(a[1]),signed32(a[2]),a[3]);
    },CLR_INVALID);
    gdi("SetStretchBltMode",2,[this](Args a){
        const auto device=dc(a[0]);
        ::SetLastError(ERROR_SUCCESS);
        const auto previous=::SetStretchBltMode(device,signed32(a[1]));
        if(!previous) {
            const auto error=::GetLastError();
            if(error)p.set_error(error);
        }
        return U32(previous);
    });
    gdi("StretchBlt",11,[this](Args a){
        return native_bool(::StretchBlt(dc(a[0]),signed32(a[1]),signed32(a[2]),
            signed32(a[3]),signed32(a[4]),a[5]?dc(a[5]):nullptr,signed32(a[6]),
            signed32(a[7]),signed32(a[8]),signed32(a[9]),a[10]));
    });
    gdi("BitBlt",9,[this](Args a){
        return native_bool(::BitBlt(dc(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),signed32(a[4]),
            a[5]?dc(a[5]):nullptr,signed32(a[6]),signed32(a[7]),a[8]));
    });
    api("msimg32.dll","AlphaBlend",11,[this](Args a){
        static_assert(sizeof(BLENDFUNCTION)==sizeof(U32));
        const auto mode=std::bit_cast<BLENDFUNCTION>(a[10]);
        const auto native_dc=[this](U32 handle){
            try {return dc(handle);}
            catch(const InvalidHandle&) {return HDC{};}
        };
        const auto destination=native_dc(a[0]);
        const auto source=native_dc(a[5]);
        const auto host_error=::GetLastError();
        constexpr DWORD sentinel=0xffffffffu;
        ::SetLastError(sentinel);
        const auto result=::AlphaBlend(destination,signed32(a[1]),signed32(a[2]),signed32(a[3]),
            signed32(a[4]),source,signed32(a[6]),signed32(a[7]),signed32(a[8]),signed32(a[9]),mode);
        const auto error=::GetLastError();
        ::SetLastError(host_error);
        if(error!=sentinel)p.set_error(error);
        return U32(result);
    });
    gdi("LineTo",3,[this](Args a){return native_bool(::LineTo(dc(a[0]),signed32(a[1]),signed32(a[2])));});
    gdi("Rectangle",5,[this](Args a){
        return native_bool(::Rectangle(dc(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),signed32(a[4])));
    });
    for(const auto name:{"MoveToEx","SetViewportOrgEx","OffsetViewportOrgEx"}) {
        using WritePoint=BOOL(WINAPI*)(HDC,int,int,LPPOINT);
        const WritePoint writer=std::string_view(name)=="MoveToEx"?::MoveToEx:
            std::string_view(name)=="SetViewportOrgEx"?::SetViewportOrgEx : ::OffsetViewportOrgEx;
        gdi(name,4,[this,writer](Args a){
            if(a[3])p.memory.check(a[3],8,Memory::Write);
            POINT previous{};
            const auto result=writer(dc(a[0]),signed32(a[1]),signed32(a[2]),a[3]?&previous:nullptr);
            if(result && a[3]) {
                p.memory.store(a[3],U32(previous.x),32);
                p.memory.store(a[3]+4,U32(previous.y),32);
            }
            return native_bool(result);
        });
    }
    gdi("SetMapMode",2,[this](Args a){return U32(::SetMapMode(dc(a[0]),signed32(a[1])));});
    gdi("SetBkMode",2,[this](Args a){return U32(::SetBkMode(dc(a[0]),signed32(a[1])));});
    gdi("SetBkColor",2,[this](Args a){return ::SetBkColor(dc(a[0]),a[1]);},CLR_INVALID);
    gdi("SetTextColor",2,[this](Args a){return ::SetTextColor(dc(a[0]),a[1]);},CLR_INVALID);
}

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

} // namespace wr::gui_runtime
#endif
