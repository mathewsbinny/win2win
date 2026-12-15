#include "gui_runtime.hpp"

#ifdef _WIN32
#include <algorithm>
#include <objidl.h>
#include <gdiplus.h>

namespace wr::gui_runtime {

namespace {
namespace gp = Gdiplus;
namespace flat = Gdiplus::DllExports;

class GuestImageStream {
    Process& process_;
    U32 guest_;
    static constexpr U32 maximum=16u*1024u*1024u;

    U32 invoke(unsigned slot,std::span<const U32> args) {
        const auto vtable=process_.memory.load(guest_,32);
        const auto method=process_.memory.load(vtable+slot*4,32);
        return process_.callback(method,args);
    }

    bool seek(U32 origin,U32 offset,U32 writeback,U32& position) {
        const std::array<U32,5> args{guest_,offset,0,origin,writeback};
        if(FAILED(HRESULT(invoke(5,args))))return false;
        if(process_.memory.load(writeback+4,32))return false;
        position=process_.memory.load(writeback,32);
        return true;
    }

public:
    GuestImageStream(Process& process,U32 guest):process_(process),guest_(guest){}

    std::shared_ptr<IStream> snapshot() {
        IStream* raw{};
        if(FAILED(::CreateStreamOnHGlobal(nullptr,TRUE,&raw)))return {};
        std::shared_ptr<IStream> native(raw,[](IStream* stream){stream->Release();});
        Scratch scratch(process_);
        constexpr U32 capacity=60*1024;
        const auto writeback=scratch.alloc(8), data=scratch.alloc(capacity);
        U32 original{},length{},ignored{};
        if(!seek(STREAM_SEEK_CUR,0,writeback,original))return {};
        if(!seek(STREAM_SEEK_END,0,writeback,length) || length>maximum ||
           original>maximum || !seek(STREAM_SEEK_SET,0,writeback,ignored)) {
            (void)seek(STREAM_SEEK_SET,original,writeback,ignored);
            return {};
        }
        std::vector<std::uint8_t> bytes(capacity);
        bool complete=true;
        for(U32 copied=0;copied<length;) {
            const auto chunk=std::min(length-copied,capacity);
            process_.memory.store(writeback,0,32);
            const std::array<U32,4> args{guest_,data,chunk,writeback};
            const auto status=HRESULT(invoke(3,args));
            const auto count=process_.memory.load(writeback,32);
            if(FAILED(status) || !count || count>chunk){complete=false;break;}
            process_.memory.copy_out(data,std::span(bytes).first(count));
            ULONG written{};
            if(FAILED(native->Write(bytes.data(),count,&written)) || written!=count){
                complete=false;
                break;
            }
            copied+=count;
        }
        if(!seek(STREAM_SEEK_SET,original,writeback,ignored) || !complete)return {};
        LARGE_INTEGER offset{};
        offset.QuadPart=original;
        if(FAILED(native->Seek(offset,STREAM_SEEK_SET,nullptr)))return {};
        return native;
    }

    void sync_position(IStream& native) {
        ULARGE_INTEGER position{};
        if(FAILED(native.Seek({},STREAM_SEEK_CUR,&position)) || position.QuadPart>maximum)return;
        Scratch scratch(process_);
        U32 ignored{};
        (void)seek(STREAM_SEEK_SET,U32(position.QuadPart),scratch.alloc(8),ignored);
    }
};

class GuestGdiPlus {
    struct Image {
        gp::GpImage* object{};
        std::shared_ptr<IStream> source;
    };
    Gui& gui_;
    Process& p_;
    U32 next_{1};
    std::map<U32,ULONG_PTR> startups_;
    std::map<U32,Image> images_;
    std::set<U32> allocations_;

    gp::GpImage* image(U32 id) {
        const auto found=images_.find(id);
        return found==images_.end()?nullptr:found->second.object;
    }

    U32 store_image(gp::GpImage* object,std::shared_ptr<IStream> source) {
        try {
            const auto id=next_++;
            images_.emplace(id,Image{object,std::move(source)});
            return id;
        } catch(...) {
            flat::GdipDisposeImage(object);
            throw;
        }
    }

public:
    explicit GuestGdiPlus(Gui& gui):gui_(gui),p_(gui.p){}
    ~GuestGdiPlus() {
        for(const auto& [id,entry]:images_)flat::GdipDisposeImage(entry.object);
        images_.clear();
        for(const auto& [id,token]:startups_)gp::GdiplusShutdown(token);
    }

    U32 startup(Args a) {
        if(!a[0] || !a[1])return gp::InvalidParameter;
        p_.memory.check(a[0],4,Memory::Write);
        p_.memory.check(a[1],16,Memory::Read);
        const auto version=p_.memory.load(a[1],32);
        if(version!=1)return gp::UnsupportedGdiplusVersion;
        if(p_.memory.load(a[1]+4,32) || p_.memory.load(a[1]+8,32))return gp::NotImplemented;
        gp::GdiplusStartupInput input;
        input.SuppressExternalCodecs=TRUE;
        ULONG_PTR token{};
        const auto status=gp::GdiplusStartup(&token,&input,nullptr);
        if(status!=gp::Ok)return status;
        const auto id=next_++;
        try {startups_.emplace(id,token);}
        catch(...) {gp::GdiplusShutdown(token);throw;}
        p_.memory.store(a[0],id,32);
        return gp::Ok;
    }

    U32 shutdown(Args a) {
        const auto match=startups_.find(a[0]);
        if(match==startups_.end())return 0;
        if(startups_.size()==1) {
            for(const auto& [id,entry]:images_)flat::GdipDisposeImage(entry.object);
            images_.clear();
        }
        gp::GdiplusShutdown(match->second);
        startups_.erase(match);
        return 0;
    }

    U32 allocate(Args a) {
        if(startups_.empty() || a[0]>512u*1024u*1024u)return 0;
        const auto address=p_.allocate_bytes(std::max(1u,a[0]));
        try {allocations_.insert(address);}
        catch(...) {p_.memory.release(address);throw;}
        return address;
    }

    U32 free(Args a) {
        if(allocations_.erase(a[0]))p_.memory.release(a[0]);
        return 0;
    }

    U32 from_stream(Args a,bool color_management) {
        if(!a[1] || !a[0])return gp::InvalidParameter;
        p_.memory.check(a[1],4,Memory::Write);
        if(startups_.empty())return gp::GdiplusNotInitialized;
        p_.memory.store(a[1],0,32);
        GuestImageStream guest(p_,a[0]);
        auto snapshot=guest.snapshot();
        if(!snapshot)return gp::InvalidParameter;
        gp::GpBitmap* bitmap{};
        const auto status=color_management?
            flat::GdipCreateBitmapFromStreamICM(snapshot.get(),&bitmap):
            flat::GdipCreateBitmapFromStream(snapshot.get(),&bitmap);
        try {guest.sync_position(*snapshot);}
        catch(...) {if(bitmap)flat::GdipDisposeImage(bitmap);throw;}
        if(status==gp::Ok)p_.memory.store(a[1],store_image(bitmap,std::move(snapshot)),32);
        else if(bitmap)flat::GdipDisposeImage(bitmap);
        return status;
    }

    U32 clone(Args a) {
        const auto found=images_.find(a[0]);
        if(found==images_.end() || !a[1])return gp::InvalidParameter;
        p_.memory.check(a[1],4,Memory::Write);
        gp::GpImage* clone{};
        const auto status=flat::GdipCloneImage(found->second.object,&clone);
        if(status==gp::Ok)p_.memory.store(a[1],store_image(clone,found->second.source),32);
        return status;
    }

    U32 dispose(Args a) {
        const auto found=images_.find(a[0]);
        if(found==images_.end())return gp::InvalidParameter;
        const auto status=flat::GdipDisposeImage(found->second.object);
        if(status==gp::Ok)images_.erase(found);
        return status;
    }

    U32 get_bitmap(Args a) {
        auto* bitmap=image(a[0]);
        if(!bitmap || !a[1])return gp::InvalidParameter;
        p_.memory.check(a[1],4,Memory::Write);
        HBITMAP result{};
        const auto status=flat::GdipCreateHBITMAPFromBitmap(static_cast<gp::GpBitmap*>(bitmap),&result,a[2]);
        if(status!=gp::Ok)return status;
        using Bitmap=std::unique_ptr<std::remove_pointer_t<HBITMAP>,decltype(&::DeleteObject)>;
        Bitmap owned(result,::DeleteObject);
        DIBSECTION info{};
        if(!::GetObjectW(result,sizeof(info),&info))return gp::GenericError;
        if(!info.dsBm.bmBits) {
            p_.memory.store(a[1],gui_.store_gdi_object(owned.release(),true),32);
            return gp::Ok;
        }

        // GetHBITMAP normally returns a DIB section. Share its storage with
        // the guest, using the same handle/pixel lifetime as CreateDIBSection.
        if(info.dsBm.bmWidthBytes<=0 || info.dsBm.bmHeight<=0)
            return gp::GenericError;
        const auto bytes=std::uint64_t(info.dsBm.bmWidthBytes)*U32(info.dsBm.bmHeight);
        if(bytes>512ull*1024*1024)return gp::OutOfMemory;
        const auto pixels=p_.map_external_bytes(std::span(
            static_cast<std::uint8_t*>(info.dsBm.bmBits),std::size_t(bytes)));
        if(!pixels)return gp::OutOfMemory;
        U32 token{};
        try {
            token=gui_.token(Kind::gdi,reinterpret_cast<std::uintptr_t>(result),0,true,false);
            gui_.dib_pixels.emplace(token,pixels);
            p_.memory.store(a[1],token,32);
        } catch(...) {
            if(token){gui_.dib_pixels.erase(token);gui_.handles.erase(token);}
            p_.memory.release(pixels);
            throw;
        }
        (void)owned.release();
        return gp::Ok;
    }
};
}

void Gui::install_gdiplus() {
    const auto state=std::make_shared<GuestGdiPlus>(*this);
    api("gdiplus.dll","GdiplusStartup",3,[state](Args a){return state->startup(a);});
    api("gdiplus.dll","GdiplusShutdown",1,[state](Args a){return state->shutdown(a);});
    api("gdiplus.dll","GdipAlloc",1,[state](Args a){return state->allocate(a);});
    api("gdiplus.dll","GdipFree",1,[state](Args a){return state->free(a);});
    api("gdiplus.dll","GdipCreateBitmapFromStream",2,[state](Args a){return state->from_stream(a,false);});
    api("gdiplus.dll","GdipCreateBitmapFromStreamICM",2,[state](Args a){return state->from_stream(a,true);});
    api("gdiplus.dll","GdipCloneImage",2,[state](Args a){return state->clone(a);});
    api("gdiplus.dll","GdipDisposeImage",1,[state](Args a){return state->dispose(a);});
    api("gdiplus.dll","GdipCreateHBITMAPFromBitmap",3,[state](Args a){return state->get_bitmap(a);});
}

} // namespace wr::gui_runtime
#endif
