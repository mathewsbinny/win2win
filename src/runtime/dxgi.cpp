#include "dxgi_host.hpp"
#include "gui_callback.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

namespace wr {
namespace {
constexpr char library[]="dxgi.dll";
enum class Kind { factory, adapter, output, swap_chain };

struct ReleaseNative {
    void operator()(IUnknown* value) const noexcept {if(value)value->Release();}
};
using Native=std::unique_ptr<IUnknown,ReleaseNative>;

struct Object {
    Kind kind;
    Native host;
    U32 references{1};
    U32 guest_window{};
};

class Dxgi {
    struct PresentTiming {
        LONGLONG start_qpc{};
        LONGLONG duration_qpc{};
        DWORD thread_id{};
    };

    Process& p;
    D3D11DeviceLookup find_device;
    D3D11TextureWrap wrap_texture;
    std::array<U32,4> tables{};
    std::map<HMONITOR,U32> monitors;
    std::map<U32,Object> objects;
    std::uint64_t present_frames_{};
    std::uint64_t captured_frames_{};
    Native capture_staging_;
    UINT capture_width_{}, capture_height_{};
    DXGI_FORMAT capture_format_{DXGI_FORMAT_UNKNOWN};
    std::filesystem::path present_timing_path_;
    LARGE_INTEGER timing_frequency_{};
    std::vector<PresentTiming> present_timings_;

    void write_present_timings() noexcept {
        if(present_timing_path_.empty())return;
        try {
            const auto parent=present_timing_path_.parent_path();
            if(!parent.empty()) {
                std::error_code error;
                std::filesystem::create_directories(parent,error);
            }
            std::ofstream output(present_timing_path_,std::ios::trunc);
            if(!output)return;
            output<<"start_qpc,present_duration_qpc,thread_id,qpc_frequency\n";
            for(const auto& timing:present_timings_)
                output<<timing.start_qpc<<','<<timing.duration_qpc<<','<<timing.thread_id<<','<<timing_frequency_.QuadPart<<'\n';
        } catch(...) {}
    }

    void capture_present_frame(IDXGISwapChain& chain) noexcept {
        if(p.options.capture_present_dir.empty())return;
        const auto frame=++present_frames_;
        const auto every=p.options.capture_present_every?p.options.capture_present_every:1u;
        if(frame!=1 && (frame%every)!=0)return;
        try {
            ID3D11Texture2D* backbuffer_raw=nullptr;
            if(FAILED(chain.GetBuffer(0,__uuidof(ID3D11Texture2D),reinterpret_cast<void**>(&backbuffer_raw))) || !backbuffer_raw)return;
            Native backbuffer_owner(backbuffer_raw);
            D3D11_TEXTURE2D_DESC desc{};
            backbuffer_raw->GetDesc(&desc);
            if(!desc.Width || !desc.Height || desc.Width>8192 || desc.Height>8192)return;
            const bool is_bgra=desc.Format==DXGI_FORMAT_B8G8R8A8_UNORM || desc.Format==DXGI_FORMAT_B8G8R8A8_UNORM_SRGB ||
                desc.Format==DXGI_FORMAT_B8G8R8X8_UNORM || desc.Format==DXGI_FORMAT_B8G8R8X8_UNORM_SRGB;
            const bool is_rgba=desc.Format==DXGI_FORMAT_R8G8B8A8_UNORM || desc.Format==DXGI_FORMAT_R8G8B8A8_UNORM_SRGB;
            if(!is_bgra && !is_rgba)return;
            ID3D11Device* device_raw=nullptr;
            backbuffer_raw->GetDevice(&device_raw);
            if(!device_raw)return;
            Native device_owner(device_raw);
            ID3D11DeviceContext* context_raw=nullptr;
            device_raw->GetImmediateContext(&context_raw);
            if(!context_raw)return;
            Native context_owner(context_raw);
            if(!capture_staging_ || capture_width_!=desc.Width || capture_height_!=desc.Height || capture_format_!=desc.Format) {
                capture_staging_.reset();
                D3D11_TEXTURE2D_DESC staging_desc=desc;
                staging_desc.MipLevels=1;
                staging_desc.ArraySize=1;
                staging_desc.SampleDesc={1,0};
                staging_desc.Usage=D3D11_USAGE_STAGING;
                staging_desc.BindFlags=0;
                staging_desc.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
                staging_desc.MiscFlags=0;
                ID3D11Texture2D* staging_raw=nullptr;
                if(FAILED(device_raw->CreateTexture2D(&staging_desc,nullptr,&staging_raw)) || !staging_raw)return;
                capture_staging_.reset(staging_raw);
                capture_width_=desc.Width;
                capture_height_=desc.Height;
                capture_format_=desc.Format;
            }
            auto* staging=static_cast<ID3D11Texture2D*>(capture_staging_.get());
            if(desc.SampleDesc.Count>1) {
                D3D11_TEXTURE2D_DESC resolved_desc=desc;
                resolved_desc.MipLevels=1;
                resolved_desc.ArraySize=1;
                resolved_desc.SampleDesc={1,0};
                resolved_desc.Usage=D3D11_USAGE_DEFAULT;
                resolved_desc.BindFlags=0;
                resolved_desc.CPUAccessFlags=0;
                resolved_desc.MiscFlags=0;
                ID3D11Texture2D* resolved_raw=nullptr;
                if(FAILED(device_raw->CreateTexture2D(&resolved_desc,nullptr,&resolved_raw)) || !resolved_raw)return;
                Native resolved_owner(resolved_raw);
                context_raw->ResolveSubresource(resolved_raw,0,backbuffer_raw,0,desc.Format);
                context_raw->CopyResource(staging,resolved_raw);
            } else {
                context_raw->CopyResource(staging,backbuffer_raw);
            }
            D3D11_MAPPED_SUBRESOURCE mapped{};
            if(FAILED(context_raw->Map(staging,0,D3D11_MAP_READ,0,&mapped)) || !mapped.pData)return;
            const std::uint32_t row_stride=(desc.Width*3u+3u)&~3u;
            const std::uint32_t image_size=row_stride*desc.Height;
            std::vector<std::uint8_t> pixels(image_size,0);
            const auto* src_base=static_cast<const std::uint8_t*>(mapped.pData);
            for(UINT y=0;y<desc.Height;++y) {
                const auto* src_row=src_base+std::size_t(desc.Height-1-y)*mapped.RowPitch;
                auto* dst_row=pixels.data()+std::size_t(y)*row_stride;
                for(UINT x=0;x<desc.Width;++x) {
                    const auto* px=src_row+std::size_t(x)*4u;
                    auto* out=dst_row+std::size_t(x)*3u;
                    if(is_bgra) {
                        out[0]=px[0];
                        out[1]=px[1];
                        out[2]=px[2];
                    } else {
                        out[0]=px[2];
                        out[1]=px[1];
                        out[2]=px[0];
                    }
                }
            }
            context_raw->Unmap(staging,0);
            std::error_code ec;
            std::filesystem::create_directories(p.options.capture_present_dir,ec);
            if(ec)return;
            const auto write_bmp=[&](const std::filesystem::path& path) {
                std::ofstream file(path,std::ios::binary|std::ios::trunc);
                if(!file)return false;
                BITMAPFILEHEADER bfh{};
                bfh.bfType=0x4D42;
                bfh.bfOffBits=sizeof(BITMAPFILEHEADER)+sizeof(BITMAPINFOHEADER);
                bfh.bfSize=bfh.bfOffBits+image_size;
                BITMAPINFOHEADER bih{};
                bih.biSize=sizeof(BITMAPINFOHEADER);
                bih.biWidth=LONG(desc.Width);
                bih.biHeight=LONG(desc.Height);
                bih.biPlanes=1;
                bih.biBitCount=24;
                bih.biCompression=BI_RGB;
                bih.biSizeImage=image_size;
                file.write(reinterpret_cast<const char*>(&bfh),sizeof(bfh));
                file.write(reinterpret_cast<const char*>(&bih),sizeof(bih));
                file.write(reinterpret_cast<const char*>(pixels.data()),std::streamsize(pixels.size()));
                return file.good();
            };
            const auto tmp_latest=p.options.capture_present_dir/"frame_latest.bmp.tmp";
            const auto latest=p.options.capture_present_dir/"frame_latest.bmp";
            if(write_bmp(tmp_latest)) {
                std::filesystem::rename(tmp_latest,latest,ec);
            }
            if(captured_frames_<512) {
                char filename[32]{};
                std::snprintf(filename,sizeof(filename),"frame_%06llu.bmp",static_cast<unsigned long long>(frame));
                if(write_bmp(p.options.capture_present_dir/filename))++captured_frames_;
            }
        } catch(...) {
        }
    }

    GUID guid(U32 address) {
        GUID value{};
        p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(value)));
        return value;
    }

    U32 wrap(Kind kind,Native host) {
        for(auto& [token,object]:objects) {
            if(object.kind==kind && object.host.get()==host.get()) {
                ++object.references;
                host.release();
                return token;
            }
        }
        if(objects.size()>=65536)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI interface limit");
        const auto token=p.allocate_bytes(4);
        try {
            p.memory.store(token,tables[std::size_t(kind)],32);
            p.memory.protect(token,4,Memory::Read);
            objects.emplace(token,Object{kind,std::move(host)});
        } catch(...) {
            p.memory.release(token);
            throw;
        }
        return token;
    }

    U32 create(U32 identifier,U32 output) {
        if(!identifier || !output)return U32(E_POINTER);
        p.memory.check(output,4,Memory::Write);
        const auto iid=guid(identifier);
        p.memory.store(output,0,32);
        if(!IsEqualGUID(iid,IID_IDXGIFactory))return U32(E_NOINTERFACE);
        IDXGIFactory* factory=nullptr;
        const auto status=::CreateDXGIFactory(IID_IDXGIFactory,reinterpret_cast<void**>(&factory));
        Native host(factory);
        if(SUCCEEDED(status))p.memory.store(output,wrap(Kind::factory,std::move(host)),32);
        return status;
    }

    U32 query(const Object& object,U32 token,U32 identifier,U32 output) {
        if(!identifier || !output)return U32(E_POINTER);
        p.memory.check(output,4,Memory::Write);
        const auto iid=guid(identifier);
        p.memory.store(output,0,32);
        const auto& concrete=object.kind==Kind::factory?IID_IDXGIFactory:
            object.kind==Kind::adapter?IID_IDXGIAdapter:
            object.kind==Kind::output?IID_IDXGIOutput:IID_IDXGISwapChain;
        if(!IsEqualGUID(iid,concrete) && !IsEqualGUID(iid,IID_IDXGIObject) &&
           !IsEqualGUID(iid,IID_IUnknown))return U32(E_NOINTERFACE);
        auto& owned=objects.at(token);
        owned.host->AddRef();
        ++owned.references;
        p.memory.store(output,token,32);
        return S_OK;
    }

    U32 enumerate(IDXGIFactory& factory,U32 index,U32 output) {
        if(!output)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.store(output,0,32);
        IDXGIAdapter* adapter=nullptr;
        const auto status=factory.EnumAdapters(index,&adapter);
        Native host(adapter);
        if(SUCCEEDED(status))p.memory.store(output,wrap(Kind::adapter,std::move(host)),32);
        return status;
    }

    U32 describe(IDXGIAdapter& adapter,U32 output) {
        if(!output)return U32(E_INVALIDARG);
        constexpr std::size_t guest_size=292;
        p.memory.check(output,guest_size,Memory::Write);
        DXGI_ADAPTER_DESC description{};
        const auto status=adapter.GetDesc(&description);
        if(FAILED(status))return status;
        // Reproduce the PE32 memory caps measured by the WOW64 DXGI fixture.
        // Shared memory is limited by the remaining range below the 64 KiB reservation.
        constexpr SIZE_T guest_memory_limit=0xffff0000ull;
        constexpr SIZE_T guest_dedicated_video_limit=3ull<<30;
        const auto video=std::min(description.DedicatedVideoMemory,guest_dedicated_video_limit);
        const auto system=std::min(description.DedicatedSystemMemory,guest_memory_limit-video);
        const auto shared=std::min(description.SharedSystemMemory,guest_memory_limit-video-system);
        const std::array<U32,9> fields{description.VendorId,description.DeviceId,description.SubSysId,
            description.Revision,U32(video),U32(system),U32(shared),
            description.AdapterLuid.LowPart,U32(description.AdapterLuid.HighPart)};
        static_assert(sizeof(description.Description)+sizeof(fields)==guest_size);
        std::array<std::uint8_t,guest_size> guest{};
        std::memcpy(guest.data(),description.Description,sizeof(description.Description));
        std::memcpy(guest.data()+sizeof(description.Description),fields.data(),sizeof(fields));
        p.memory.copy_in(output,guest);
        return status;
    }

    U32 enumerate_output(IDXGIAdapter& adapter,U32 index,U32 output) {
        if(!output)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.store(output,0,32);
        IDXGIOutput* display=nullptr;
        const auto status=adapter.EnumOutputs(index,&display);
        Native host(display);
        if(SUCCEEDED(status))p.memory.store(output,wrap(Kind::output,std::move(host)),32);
        return status;
    }

    U32 monitor_token(HMONITOR monitor) {
        if(!monitor)return 0;
        if(const auto existing=monitors.find(monitor);existing!=monitors.end())return existing->second;
        auto& next=p.state().next_handle;
        if(monitors.size()>=256 || next>=0xd0000000u)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI monitor handle limit");
        const auto token=next;
        monitors.emplace(monitor,token);
        next+=16;
        return token;
    }

    U32 describe_output(IDXGIOutput& display,U32 output) {
        if(!output)return U32(DXGI_ERROR_INVALID_CALL);
        constexpr std::size_t guest_size=92;
        p.memory.check(output,guest_size,Memory::Write);
        DXGI_OUTPUT_DESC description{};
        const auto status=display.GetDesc(&description);
        if(FAILED(status))return status;
        const auto& rect=description.DesktopCoordinates;
        const std::array<U32,7> fields{U32(rect.left),U32(rect.top),U32(rect.right),
            U32(rect.bottom),U32(description.AttachedToDesktop),U32(description.Rotation),
            monitor_token(description.Monitor)};
        static_assert(sizeof(description.DeviceName)+sizeof(fields)==guest_size);
        std::array<std::uint8_t,guest_size> guest{};
        std::memcpy(guest.data(),description.DeviceName,sizeof(description.DeviceName));
        std::memcpy(guest.data()+sizeof(description.DeviceName),fields.data(),sizeof(fields));
        p.memory.copy_in(output,guest);
        return status;
    }

    U32 mode_list(IDXGIOutput& display) {
        static_assert(sizeof(DXGI_MODE_DESC)==28);
        const auto format=DXGI_FORMAT(p.argument(1));
        const auto flags=p.argument(2);
        const auto count_address=p.argument(3);
        const auto output=p.argument(4);
        if(!count_address)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.check(count_address,4,Memory::Write);
        UINT count=p.memory.load(count_address,32);
        if(!output) {
            const auto status=display.GetDisplayModeList(format,flags,&count,nullptr);
            p.memory.store(count_address,count,32);
            return status;
        }
        const auto capacity=count;
        if(capacity>4096)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI display mode list limit");
        if(capacity)p.memory.check(output,capacity*sizeof(DXGI_MODE_DESC),Memory::Write);
        std::vector<DXGI_MODE_DESC> modes(std::max(1u,capacity));
        const auto status=display.GetDisplayModeList(format,flags,&count,modes.data());
        if(SUCCEEDED(status)) {
            if(count>capacity)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI returned too many modes");
            if(count)p.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(modes.data()),
                                                      count*sizeof(DXGI_MODE_DESC)));
        }
        p.memory.store(count_address,count,32);
        return status;
    }

    U32 closest_mode(IDXGIOutput& display) {
        const auto requested=p.argument(1);
        const auto output=p.argument(2);
        const auto device=p.argument(3);
        if(!requested || !output)return U32(DXGI_ERROR_INVALID_CALL);
        auto* native=device?find_device(device):nullptr;
        if(device && !native)return U32(DXGI_ERROR_INVALID_CALL);
        DXGI_MODE_DESC request{},selected{};
        p.memory.copy_out(requested,std::span(reinterpret_cast<std::uint8_t*>(&request),sizeof(request)));
        p.memory.check(output,sizeof(selected),Memory::Write);
        const auto status=display.FindClosestMatchingMode(&request,&selected,native);
        if(SUCCEEDED(status))p.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(&selected),
                                                              sizeof(selected)));
        return status;
    }

    HWND window(U32 token) {
        return reinterpret_cast<HWND>(p.gui()->owned_native_window(token));
    }

    U32 associate(IDXGIFactory& factory) {
        const auto token=p.argument(1);
        const auto hwnd=token?window(token):nullptr;
        if(token && !hwnd)return U32(DXGI_ERROR_INVALID_CALL);
        return factory.MakeWindowAssociation(hwnd,p.argument(2));
    }

    U32 create_swap_chain(IDXGIFactory& factory) {
        const auto device=p.argument(1);
        const auto input=p.argument(2);
        const auto output=p.argument(3);
        if(!input || !output)return U32(DXGI_ERROR_INVALID_CALL);
        auto* host_device=find_device(device);
        if(!host_device)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.check(output,4,Memory::Write);
        struct GuestDesc {
            DXGI_MODE_DESC mode;
            DXGI_SAMPLE_DESC sample;
            U32 usage,buffers,window,windowed,effect,flags;
        } guest{};
        static_assert(sizeof(guest)==60);
        p.memory.copy_out(input,std::span(reinterpret_cast<std::uint8_t*>(&guest),sizeof(guest)));
        const auto hwnd=window(guest.window);
        if(!hwnd)return U32(DXGI_ERROR_INVALID_CALL);
        DXGI_SWAP_CHAIN_DESC description{guest.mode,guest.sample,guest.usage,guest.buffers,hwnd,
                                         BOOL(guest.windowed),DXGI_SWAP_EFFECT(guest.effect),guest.flags};
        IDXGISwapChain* chain=nullptr;
        const auto status=factory.CreateSwapChain(host_device,&description,&chain);
        Native host(chain);
        U32 token=0;
        if(SUCCEEDED(status)) {
            token=wrap(Kind::swap_chain,std::move(host));
            objects.at(token).guest_window=guest.window;
        }
        p.memory.store(output,token,32);
        return status;
    }

    U32 back_buffer(IDXGISwapChain& chain) {
        const auto output=p.argument(3);
        const auto identifier=p.argument(2);
        if(!identifier || !output)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.check(output,4,Memory::Write);
        const auto iid=guid(identifier);
        p.memory.store(output,0,32);
        if(!IsEqualGUID(iid,__uuidof(ID3D11Texture2D)))return U32(E_NOINTERFACE);
        ID3D11Texture2D* texture=nullptr;
        const auto status=chain.GetBuffer(p.argument(1),iid,reinterpret_cast<void**>(&texture));
        Native host(texture);
        if(SUCCEEDED(status))p.memory.store(output,wrap_texture(*texture),32);
        return status;
    }

    U32 fullscreen_state(IDXGISwapChain& chain) {
        const auto fullscreen_address=p.argument(1);
        const auto output=p.argument(2);
        if(fullscreen_address)p.memory.check(fullscreen_address,4,Memory::Write);
        if(output)p.memory.check(output,4,Memory::Write);
        BOOL fullscreen=FALSE;
        IDXGIOutput* display=nullptr;
        const auto status=chain.GetFullscreenState(fullscreen_address?&fullscreen:nullptr,output?&display:nullptr);
        Native host(display);
        if(SUCCEEDED(status)) {
            if(output)p.memory.store(output,display?wrap(Kind::output,std::move(host)):0,32);
            if(fullscreen_address)p.memory.store(fullscreen_address,U32(fullscreen),32);
        }
        return status;
    }

    U32 swap_desc(const Object& object,IDXGISwapChain& chain) {
        const auto output=p.argument(1);
        if(!output)return U32(DXGI_ERROR_INVALID_CALL);
        p.memory.check(output,60,Memory::Write);
        DXGI_SWAP_CHAIN_DESC desc{};
        const auto status=chain.GetDesc(&desc);
        if(FAILED(status))return status;
        struct GuestSwapChain {
            DXGI_MODE_DESC mode;
            DXGI_SAMPLE_DESC sample;
            U32 usage,buffers,window,windowed,effect,flags;
        } guest{desc.BufferDesc,desc.SampleDesc,desc.BufferUsage,desc.BufferCount,
                object.guest_window,U32(desc.Windowed),U32(desc.SwapEffect),desc.Flags};
        static_assert(sizeof(guest)==60);
        p.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(&guest),sizeof(guest)));
        return status;
    }

    U32 swap_method(const Object& object,IDXGISwapChain& chain,unsigned slot) {
        switch(slot) {
        case 8: {
            capture_present_frame(chain);
            const bool measure=!present_timing_path_.empty() && present_timings_.size()<2000000;
            LARGE_INTEGER before{},after{};
            if(measure)QueryPerformanceCounter(&before);
            const auto status=chain.Present(p.argument(1),p.argument(2));
            if(measure) {
                QueryPerformanceCounter(&after);
                present_timings_.push_back({before.QuadPart,after.QuadPart-before.QuadPart,GetCurrentThreadId()});
            }
            return status;
        }
        case 9:return back_buffer(chain);
        case 10: {
            const auto token=p.argument(2);
            const auto display=objects.find(token);
            if(token && (display==objects.end() || display->second.kind!=Kind::output))return U32(DXGI_ERROR_INVALID_CALL);
            auto* target=token?static_cast<IDXGIOutput*>(display->second.host.get()):nullptr;
            const auto status=chain.SetFullscreenState(p.argument(1)!=0,target);
            check_gui_callback_failure(*p.gui());
            return status;
        }
        case 11:return fullscreen_state(chain);
        case 12:return swap_desc(object,chain);
        case 13:return chain.ResizeBuffers(p.argument(1),p.argument(2),p.argument(3),
                                           DXGI_FORMAT(p.argument(4)),p.argument(5));
        case 14: {
            if(!p.argument(1))return U32(DXGI_ERROR_INVALID_CALL);
            DXGI_MODE_DESC desc{};
            p.memory.copy_out(p.argument(1),std::span(reinterpret_cast<std::uint8_t*>(&desc),sizeof(desc)));
            const auto status=chain.ResizeTarget(&desc);
            check_gui_callback_failure(*p.gui());
            return status;
        }
        case 15: {
            const auto output=p.argument(1);
            if(!output)return U32(DXGI_ERROR_INVALID_CALL);
            p.memory.check(output,4,Memory::Write);
            IDXGIOutput* display=nullptr;
            const auto status=chain.GetContainingOutput(&display);
            Native host(display);
            p.memory.store(output,SUCCEEDED(status) && display?wrap(Kind::output,std::move(host)):0,32);
            return status;
        }
        case 17: {
            const auto output=p.argument(1);
            if(!output)return U32(DXGI_ERROR_INVALID_CALL);
            p.memory.check(output,4,Memory::Write);
            UINT count=0;
            const auto status=chain.GetLastPresentCount(&count);
            if(SUCCEEDED(status))p.memory.store(output,count,32);
            return status;
        }
        default:throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI swap-chain method unavailable");
        }
    }

    U32 dispatch(Kind kind,unsigned slot) {
        const auto token=p.argument(0);
        const auto found=objects.find(token);
        if(found==objects.end() || found->second.kind!=kind)return slot==1 || slot==2?0u:U32(E_POINTER);
        auto& object=found->second;
        if(slot==0)return query(object,token,p.argument(1),p.argument(2));
        if(slot==1) {
            ++object.references;
            return object.host->AddRef();
        }
        if(slot==2) {
            if(--object.references)return object.host->Release();
            const auto remaining=object.host.release()->Release();
            objects.erase(found);
            p.memory.release(token);
            return remaining;
        }
        if(kind==Kind::factory) {
            auto& host=*static_cast<IDXGIFactory*>(object.host.get());
            if(slot==7)return enumerate(host,p.argument(1),p.argument(2));
            if(slot==8)return associate(host);
            if(slot==10)return create_swap_chain(host);
        }
        if(kind==Kind::swap_chain)return swap_method(object,*static_cast<IDXGISwapChain*>(object.host.get()),slot);
        if(kind==Kind::adapter) {
            auto& host=*static_cast<IDXGIAdapter*>(object.host.get());
            if(slot==7)return enumerate_output(host,p.argument(1),p.argument(2));
            if(slot==8)return describe(host,p.argument(1));
        }
        if(kind==Kind::output) {
            auto& host=*static_cast<IDXGIOutput*>(object.host.get());
            if(slot==7)return describe_output(host,p.argument(1));
            if(slot==8)return mode_list(host);
            if(slot==9)return closest_mode(host);
            if(slot==10)return host.WaitForVBlank();
        }
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DXGI method is outside the implemented bridge");
    }

    void install_table(const std::shared_ptr<Dxgi>& self,Kind kind,const char* interface_name,
                       std::span<const char* const> methods,std::span<const unsigned> widths) {
        const auto table=p.allocate_bytes(4*methods.size());
        for(unsigned slot=0;slot<methods.size();++slot) {
            const auto name=std::string(interface_name)+"::"+methods[slot];
            p.register_api(library,name,widths[slot],[self,kind,slot](Process&) {return self->dispatch(kind,slot);});
            p.memory.store(table+slot*4,p.resolve(library,name),32);
        }
        p.memory.protect(table,4*methods.size(),Memory::Read);
        tables[std::size_t(kind)]=table;
    }

public:
    Dxgi(Process& process,D3D11DeviceLookup lookup,D3D11TextureWrap texture):
        p(process),find_device(std::move(lookup)),wrap_texture(std::move(texture)),
        present_timing_path_(process.options.present_timing_path) {
        if(!present_timing_path_.empty()) {
            QueryPerformanceFrequency(&timing_frequency_);
            present_timings_.reserve(262144);
        }
    }
    IDXGIAdapter* native_adapter(U32 token) {
        const auto it=objects.find(token);
        return it!=objects.end() && it->second.kind==Kind::adapter?
            static_cast<IDXGIAdapter*>(it->second.host.get()):nullptr;
    }
    ~Dxgi() {
        write_present_timings();
        for(const auto& [token,object]:objects)
            for(auto count=object.references;count>1;--count)object.host->Release();
    }

    void install(const std::shared_ptr<Dxgi>& self) {
        constexpr const char* factory[]{"QueryInterface","AddRef","Release","SetPrivateData",
            "SetPrivateDataInterface","GetPrivateData","GetParent","EnumAdapters",
            "MakeWindowAssociation","GetWindowAssociation","CreateSwapChain","CreateSoftwareAdapter"};
        constexpr unsigned factory_widths[]{3,1,1,4,3,4,3,3,3,2,4,3};
        constexpr const char* adapter[]{"QueryInterface","AddRef","Release","SetPrivateData",
            "SetPrivateDataInterface","GetPrivateData","GetParent","EnumOutputs","GetDesc","CheckInterfaceSupport"};
        constexpr unsigned adapter_widths[]{3,1,1,4,3,4,3,3,2,3};
        constexpr const char* output[]{"QueryInterface","AddRef","Release","SetPrivateData",
            "SetPrivateDataInterface","GetPrivateData","GetParent","GetDesc","GetDisplayModeList",
            "FindClosestMatchingMode","WaitForVBlank","TakeOwnership","ReleaseOwnership",
            "GetGammaControlCapabilities","SetGammaControl","GetGammaControl","SetDisplaySurface",
            "GetDisplaySurfaceData","GetFrameStatistics"};
        constexpr unsigned output_widths[]{3,1,1,4,3,4,3,2,5,4,1,3,1,2,2,2,2,2,2};
        static_assert(std::size(factory)==std::size(factory_widths));
        static_assert(std::size(adapter)==std::size(adapter_widths));
        static_assert(std::size(output)==std::size(output_widths));
        install_table(self,Kind::factory,"IDXGIFactory",factory,factory_widths);
        install_table(self,Kind::adapter,"IDXGIAdapter",adapter,adapter_widths);
        constexpr const char* swap_chain[]{"QueryInterface","AddRef","Release","SetPrivateData",
            "SetPrivateDataInterface","GetPrivateData","GetParent","GetDevice","Present","GetBuffer",
            "SetFullscreenState","GetFullscreenState","GetDesc","ResizeBuffers","ResizeTarget",
            "GetContainingOutput","GetFrameStatistics","GetLastPresentCount"};
        constexpr unsigned swap_chain_widths[]{3,1,1,4,3,4,3,3,3,4,3,3,2,6,2,2,2,2};
        static_assert(std::size(swap_chain)==std::size(swap_chain_widths));
        install_table(self,Kind::output,"IDXGIOutput",output,output_widths);
        install_table(self,Kind::swap_chain,"IDXGISwapChain",swap_chain,swap_chain_widths);
        p.register_api(library,"CreateDXGIFactory",2,[self](Process& process) {
            return self->create(process.argument(0),process.argument(1));
        });
    }
};
}

DxgiAdapterLookup install_dxgi(Process& process,D3D11DeviceLookup find_device,D3D11TextureWrap wrap_texture) {
    const auto backend=std::make_shared<Dxgi>(process,std::move(find_device),std::move(wrap_texture));
    backend->install(backend);
    return [weak=std::weak_ptr(backend)](U32 token)->IDXGIAdapter* {
        const auto owner=weak.lock();
        return owner?owner->native_adapter(token):nullptr;
    };
}

}
#endif
