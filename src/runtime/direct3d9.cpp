#include "win2win/direct3d9.hpp"
#include "win2win/process.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <map>
#include <sstream>
#include <utility>
#include <vector>

#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>
#endif

namespace wr {
#ifndef _WIN32
namespace {
class Unavailable3D9 final:public Direct3D9Backend {
public:
    void shutdown() noexcept override {}
    std::string report() const override {return "{\"backend\":\"unavailable\"}";}
};
}
std::unique_ptr<Direct3D9Backend> install_direct3d9(Process&) {
    return std::make_unique<Unavailable3D9>();
}
#else
namespace {
using Args=std::span<const U32>;
enum class Interface {root,device,surface,texture,d3dx_buffer,d3dx_table};
constexpr std::size_t max_objects=1024;
constexpr std::size_t max_surface_bytes=128u*1024*1024;
constexpr std::size_t max_texture_input_bytes=128u*1024*1024;
constexpr std::size_t max_texture_export_bytes=128u*1024*1024;
constexpr std::size_t identifier_size32=1100;

struct NativeRelease {
    void operator()(IUnknown* pointer) const {if(pointer)pointer->Release();}
};
using NativeOwner=std::unique_ptr<IUnknown,NativeRelease>;

// The optional legacy SDK is not required to build Win2Win.
struct NativeD3dxBuffer: IUnknown {
    virtual void* STDMETHODCALLTYPE GetBufferPointer()=0;
    virtual DWORD STDMETHODCALLTYPE GetBufferSize()=0;
};
constexpr GUID iid_d3dx_buffer{0x8ba5fb08,0x5195,0x40e2,{0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02}};
constexpr GUID iid_d3dx_table{0x9dca3190,0x38b9,0x4fc3,{0x92,0xe3,0x39,0xc6,0xdd,0xfb,0x35,0x8b}};
constexpr GUID iid_d3dx_table_new{0xab3c758f,0x093e,0x4356,{0xb7,0x62,0x4d,0xb1,0x8f,0x1b,0x3a,0x01}};
constexpr U32 d3dx_large_address_aware=0x20000;
constexpr U32 max_shader_words=256*1024;
constexpr U32 max_table_handles=4096;
constexpr U32 no_shader_table=0x88760b59;

struct TableDesc {
    const char* creator;
    DWORD version;
    UINT constants;
};
struct ConstantDesc {
    const char* name;
    std::array<UINT,10> fields;
    const void* defaults;
};
using NativeConstant=const char*;
struct NativeD3dxTable:NativeD3dxBuffer {
    virtual HRESULT STDMETHODCALLTYPE GetDesc(TableDesc*)=0;
    virtual HRESULT STDMETHODCALLTYPE GetConstantDesc(NativeConstant,ConstantDesc*,UINT*)=0;
    virtual UINT STDMETHODCALLTYPE GetSamplerIndex(NativeConstant)=0;
    virtual NativeConstant STDMETHODCALLTYPE GetConstant(NativeConstant,UINT)=0;
    virtual NativeConstant STDMETHODCALLTYPE GetConstantByName(NativeConstant,const char*)=0;
    virtual NativeConstant STDMETHODCALLTYPE GetConstantElement(NativeConstant,UINT)=0;
};

class D3dx9Library {
    using Create = HRESULT (WINAPI*)(IDirect3DDevice9*,const void*,UINT,IDirect3DTexture9**);
    using Save = HRESULT (WINAPI*)(NativeD3dxBuffer**,UINT,IDirect3DBaseTexture9*,const PALETTEENTRY*);
    using Reflect = HRESULT (WINAPI*)(const DWORD*,DWORD,NativeD3dxTable**);
    HMODULE module_=::LoadLibraryExW(L"d3dx9_42.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);

public:
    const Create create=module_?reinterpret_cast<Create>(
        ::GetProcAddress(module_,"D3DXCreateTextureFromFileInMemory")):nullptr;
    const Save save=module_?reinterpret_cast<Save>(
        ::GetProcAddress(module_,"D3DXSaveTextureToFileInMemory")):nullptr;
    const Reflect reflect=module_?reinterpret_cast<Reflect>(
        ::GetProcAddress(module_,"D3DXGetShaderConstantTableEx")):nullptr;
    ~D3dx9Library() {if(module_)::FreeLibrary(module_);}
};

const D3dx9Library& d3dx9_library() {
    static const D3dx9Library library;
    return library;
}

// Constant table offsets are relative to the metadata following the CTAB tag.
class ShaderMetadata {
    std::span<const DWORD> words;
    U32 type_budget=max_table_handles;

    bool fits(U32 offset,U32 length) const {
        return offset<=words.size_bytes() && length<=words.size_bytes()-offset;
    }
    U32 field(U32 offset) const {return words[offset/4];}

    bool string_at(U32 offset) const {
        if(!fits(offset,1))return false;
        const auto* first=reinterpret_cast<const char*>(words.data())+offset;
        return std::memchr(first,0,words.size_bytes()-offset)!=nullptr;
    }

    bool type_at(U32 offset,U32 depth,U32 instances) {
        if(depth==32 || offset%4 || !fits(offset,16))return false;
        const auto classification=field(offset)&0xffff;
        const auto dimensions=field(offset+4);
        const auto elements=field(offset+8)&0xffff;
        const auto members=field(offset+8)>>16;
        if(classification>5 || (dimensions&0xffff)>4 || (dimensions>>16)>4 ||
           !elements || elements>type_budget/instances)return false;
        instances*=elements;
        type_budget-=instances;
        if(!members)return true;
        const auto list=field(offset+12);
        if(classification!=5 || list%4 || !fits(list,members*8))return false;
        for(U32 index=0;index<members;++index) {
            const auto entry=list+index*8;
            if(!string_at(field(entry)) || !type_at(field(entry+4),depth+1,instances))return false;
        }
        return true;
    }

public:
    explicit ShaderMetadata(std::span<const DWORD> data):words(data) {}

    bool valid() {
        if(!fits(0,28) || field(0)!=28 || !string_at(field(4)) || !string_at(field(24)))return false;
        const auto count=field(12);
        const auto list=field(16);
        if(count>max_table_handles || list%4 || !fits(list,count*20))return false;
        for(U32 index=0;index<count;++index) {
            const auto entry=list+index*20;
            const auto registers=field(entry+4)&0xffff;
            const auto register_count=field(entry+8)&0xffff;
            const auto defaults=field(entry+16);
            if(registers>3 || !string_at(field(entry)) || !type_at(field(entry+12),0,1))return false;
            if(defaults && (defaults%4 || !fits(defaults,register_count*(registers==0?4:16))))
                return false;
        }
        return true;
    }
};

struct TableHandles {
    bool large_address_aware{};
    U32 guest_base{};
    std::vector<NativeConstant> native;
};

struct ReflectionInput {
    U32 status{};
    std::vector<DWORD> shader;
};

struct Object {
    Interface kind;
    IUnknown* native;
    U32 references{1};
    U32 locked_pixels{};
    U32 focus_window{};
    U32 guest_buffer{};
    std::unique_ptr<TableHandles> handles;
};

struct Presentation {
    D3DPRESENT_PARAMETERS native{};
    U32 guest_window{};
};

class Graphics9 final:public Direct3D9Backend {
public:
    explicit Graphics9(Process& process):p(process) {install();}
    ~Graphics9() override {shutdown();}
    void shutdown() noexcept override;
    std::string report() const override;

private:
    Process& p;
    DWORD thread=GetCurrentThreadId();
    bool stopped{};
    std::map<U32,Object> objects;
    std::map<Interface,U32> vtables;
    std::uint64_t adapters_created{},devices_created{},surfaces_wrapped{},textures_wrapped{},buffers_wrapped{},clears{},presents{},locks{},unlocks{};

    [[noreturn]] void unsupported(const std::string& message) {
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"Direct3D 9: "+message);
    }

    void install();
    void install_root();
    void install_device();
    void install_surface();
    void install_texture();
    void install_d3dx_buffer();
    void install_d3dx_table();
    U32 create_texture_from_memory(Args a);
    U32 save_texture_to_memory(Args a);
    U32 get_buffer_pointer(Args a);
    U32 reflect_shader(Args a);
    ReflectionInput read_shader(U32 address);
    U32 table_buffer(Object& value);
    U32 table_pointer(Object& value,const void* pointer);
    U32 table_handle(Object& value,NativeConstant pointer);
    NativeConstant native_handle(Object& value,U32 handle);
    void build_vtable(Interface kind,const char* name,std::span<const U32> slots);
    U32 wrap(Interface kind,IUnknown* pointer);
    Object& object(U32 token,Interface kind);
    U32 query(Interface kind,Args a);
    U32 release(Object& value);
    HWND window(U32 token) {
        return token?reinterpret_cast<HWND>(p.gui()->native_window(token)):nullptr;
    }

    std::optional<Presentation> read_presentation(U32 address);
    void write_presentation(U32 address,const Presentation& presentation);
    U32 clear_device(IDirect3DDevice9& device,Args a);
    U32 lock_surface(Object& value,Args a);
    U32 unlock_surface(Object& value);

    template<class T>
    T read(U32 address) {
        T value{};
        p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(T)));
        return value;
    }

    template<class T>
    void write(U32 address,const T& value,std::size_t count=sizeof(T)) {
        p.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&value),count));
    }

    template<class T,class Call>
    U32 output(U32 address,Call call,std::size_t count=sizeof(T)) {
        p.memory.check(address,count,Memory::Write);
        T value{};
        const auto hr=call(&value);
        if(SUCCEEDED(hr))write(address,value,count);
        return U32(hr);
    }

    U32 api(std::string name,unsigned count,std::function<U32(Args)> call,const char* dll="d3d9.dll") {
        p.register_api(dll,name,count,[this,count,call=std::move(call)](Process& q) {
            if(stopped || GetCurrentThreadId()!=thread)unsupported("foreign-thread or retired backend");
            std::array<U32,8> arguments{};
            for(unsigned i=0;i<count;++i)arguments[i]=q.argument(i);
            return call(std::span(arguments).first(count));
        });
        return p.resolve(dll,name);
    }

    template<class T,class Call>
    U32 method(Interface kind,const char* interface_name,const char* name,unsigned count,Call call) {
        return api(std::string(interface_name)+"::"+name,count,[this,kind,call=std::move(call)](Args a) {
            auto& instance=*static_cast<T*>(object(a[0],kind).native);
            return call(instance,a);
        });
    }

    void common_slots(Interface kind,const char* name,std::span<U32> slots) {
        slots[0]=api(std::string(name)+"::QueryInterface",3,[this,kind](Args a){return query(kind,a);});
        slots[1]=api(std::string(name)+"::AddRef",1,[this,kind](Args a) {
            auto& instance=object(a[0],kind);
            if(instance.references==std::numeric_limits<U32>::max())unsupported("reference count overflow");
            ++instance.references;
            return U32(instance.native->AddRef());
        });
        slots[2]=api(std::string(name)+"::Release",1,[this,kind](Args a){return release(object(a[0],kind));});
    }
};

Object& Graphics9::object(U32 token,Interface kind) {
    const auto found=objects.find(token);
    if(found==objects.end() || !found->second.native || found->second.kind!=kind)
        unsupported("stale or wrong-interface COM object");
    return found->second;
}

U32 Graphics9::wrap(Interface kind,IUnknown* pointer) {
    NativeOwner owner(pointer);
    for(auto& [token,value]:objects) {
        if(value.kind==kind && value.native==pointer) {
            if(value.references==std::numeric_limits<U32>::max())unsupported("reference count overflow");
            ++value.references;
            owner.release();
            return token;
        }
    }
    if(objects.size()>=max_objects)unsupported("COM object budget exhausted");
    const auto token=p.allocate_bytes(4);
    try {
        if(!vtables.contains(kind)) {
            switch(kind) {
            case Interface::root:install_root();break;
            case Interface::device:install_device();break;
            case Interface::surface:install_surface();break;
            case Interface::texture:install_texture();break;
            case Interface::d3dx_buffer:install_d3dx_buffer();break;
            case Interface::d3dx_table:install_d3dx_table();break;
            }
        }
        p.memory.store(token,vtables.at(kind),32);
        p.memory.protect(token,Memory::PAGE,Memory::Read);
        objects.emplace(token,Object{kind,pointer});
    } catch(...) {
        p.memory.release(token);
        throw;
    }
    owner.release();
    if(kind==Interface::root)++adapters_created;
    if(kind==Interface::device)++devices_created;
    if(kind==Interface::surface)++surfaces_wrapped;
    if(kind==Interface::texture)++textures_wrapped;
    if(kind==Interface::d3dx_buffer)++buffers_wrapped;
    return token;
}

U32 Graphics9::query(Interface kind,Args a) {
    auto& value=object(a[0],kind);
    p.memory.check(a[2],4,Memory::Write);
    const auto iid=read<GUID>(a[1]);
    const bool supported=IsEqualIID(iid,IID_IUnknown) ||
        (kind==Interface::root && IsEqualIID(iid,IID_IDirect3D9)) ||
        (kind==Interface::device && IsEqualIID(iid,IID_IDirect3DDevice9)) ||
        (kind==Interface::surface && (IsEqualIID(iid,IID_IDirect3DSurface9) || IsEqualIID(iid,IID_IDirect3DResource9))) ||
        (kind==Interface::texture && (IsEqualIID(iid,IID_IDirect3DTexture9) ||
            IsEqualIID(iid,IID_IDirect3DBaseTexture9) || IsEqualIID(iid,IID_IDirect3DResource9))) ||
        (kind==Interface::d3dx_buffer && IsEqualIID(iid,iid_d3dx_buffer)) ||
        (kind==Interface::d3dx_table && (IsEqualIID(iid,iid_d3dx_buffer) ||
            IsEqualIID(iid,iid_d3dx_table) || IsEqualIID(iid,iid_d3dx_table_new)));
    if(!supported) {
        p.memory.store(a[2],0,32);
        return U32(E_NOINTERFACE);
    }
    void* pointer=nullptr;
    const auto hr=value.native->QueryInterface(iid,&pointer);
    p.memory.store(a[2],SUCCEEDED(hr)?wrap(kind,static_cast<IUnknown*>(pointer)):0,32);
    return U32(hr);
}

U32 Graphics9::release(Object& value) {
    if(value.locked_pixels)unsupported("release of a locked surface");
    if(value.references==1 && value.guest_buffer) {
        p.memory.release(value.guest_buffer);
        value.guest_buffer=0;
    }
    if(value.references==1 && value.handles) {
        if(value.handles->guest_base)p.memory.release(value.handles->guest_base);
        value.handles.reset();
    }
    const auto remaining=value.native->Release();
    if(!--value.references)value.native=nullptr;
    return remaining;
}

std::optional<Presentation> Graphics9::read_presentation(U32 address) {
    p.memory.check(address,56,Memory::Read|Memory::Write);
    const auto fields=read<std::array<U32,14>>(address);
    if(!fields[8])return {};
    Presentation result{};
    result.guest_window=fields[7];
    result.native={
        fields[0],fields[1],D3DFORMAT(fields[2]),fields[3],D3DMULTISAMPLE_TYPE(fields[4]),fields[5],
        D3DSWAPEFFECT(fields[6]),window(fields[7]),BOOL(fields[8]),BOOL(fields[9]),
        D3DFORMAT(fields[10]),fields[11],fields[12],fields[13]
    };
    return result;
}

void Graphics9::write_presentation(U32 address,const Presentation& result) {
    const auto& value=result.native;
    write(address,std::array<U32,14>{
        value.BackBufferWidth,value.BackBufferHeight,U32(value.BackBufferFormat),value.BackBufferCount,
        U32(value.MultiSampleType),value.MultiSampleQuality,U32(value.SwapEffect),result.guest_window,
        U32(value.Windowed),U32(value.EnableAutoDepthStencil),U32(value.AutoDepthStencilFormat),
        value.Flags,value.FullScreen_RefreshRateInHz,value.PresentationInterval
    });
}

U32 Graphics9::clear_device(IDirect3DDevice9& device,Args a) {
    if(a[1]>4096)return U32(D3DERR_INVALIDCALL);
    std::vector<D3DRECT> rectangles(a[1]);
    if(a[1])p.memory.copy_out(a[2],std::span(reinterpret_cast<std::uint8_t*>(rectangles.data()),
        rectangles.size()*sizeof(D3DRECT)));
    const auto hr=device.Clear(a[1],rectangles.empty()?nullptr:rectangles.data(),a[3],a[4],
        std::bit_cast<float>(a[5]),a[6]);
    if(SUCCEEDED(hr))++clears;
    return U32(hr);
}

U32 Graphics9::lock_surface(Object& value,Args a) {
    if(value.locked_pixels)return U32(D3DERR_INVALIDCALL);
    p.memory.check(a[1],8,Memory::Write);
    auto& surface=*static_cast<IDirect3DSurface9*>(value.native);
    D3DSURFACE_DESC description{};
    const auto described=surface.GetDesc(&description);
    if(FAILED(described))return U32(described);
    U32 pixel_size=0;
    switch(description.Format) {
    case D3DFMT_X8R8G8B8: case D3DFMT_A8R8G8B8: pixel_size=4;break;
    case D3DFMT_R5G6B5: case D3DFMT_X1R5G5B5: case D3DFMT_A1R5G5B5: pixel_size=2;break;
    default:unsupported("LockRect format has no guest layout");
    }
    RECT rect{0,0,LONG(description.Width),LONG(description.Height)};
    if(a[2])rect=read<RECT>(a[2]);
    if(rect.left<0 || rect.top<0 || rect.right<=rect.left || rect.bottom<=rect.top ||
       U32(rect.right)>description.Width || U32(rect.bottom)>description.Height)
        return U32(D3DERR_INVALIDCALL);
    D3DLOCKED_RECT lock{};
    const auto hr=surface.LockRect(&lock,a[2]?&rect:nullptr,a[3]);
    if(FAILED(hr))return U32(hr);
    const auto line=std::uint64_t(rect.right-rect.left)*pixel_size;
    const auto rows=std::uint64_t(rect.bottom-rect.top);
    const auto length=lock.Pitch>0?(rows-1)*U32(lock.Pitch)+line:0;
    if(!length || std::uint64_t(lock.Pitch)<line || length>max_surface_bytes || !lock.pBits) {
        surface.UnlockRect();
        unsupported("LockRect geometry exceeds guest memory profile");
    }
    U32 pixels=0;
    try {
        pixels=p.map_external_bytes(std::span(static_cast<std::uint8_t*>(lock.pBits),std::size_t(length)));
        if(pixels && (a[3]&D3DLOCK_READONLY))p.memory.protect(pixels,std::size_t(length),Memory::Read);
    } catch(...) {
        if(pixels)p.memory.release(pixels);
        surface.UnlockRect();
        throw;
    }
    if(!pixels) {
        surface.UnlockRect();
        return U32(D3DERR_OUTOFVIDEOMEMORY);
    }
    value.locked_pixels=pixels;
    write(a[1],std::array<U32,2>{U32(lock.Pitch),pixels});
    ++locks;
    return U32(hr);
}

U32 Graphics9::unlock_surface(Object& value) {
    if(!value.locked_pixels)return U32(D3DERR_INVALIDCALL);
    const auto hr=static_cast<IDirect3DSurface9*>(value.native)->UnlockRect();
    if(SUCCEEDED(hr)) {
        p.memory.release(value.locked_pixels);
        value.locked_pixels=0;
        ++unlocks;
    }
    return U32(hr);
}

void Graphics9::build_vtable(Interface kind,const char* name,std::span<const U32> slots) {
    const auto table=p.allocate_bytes(slots.size()*sizeof(U32));
    for(std::size_t index=0;index<slots.size();++index) {
        auto thunk=slots[index];
        if(!thunk) {
            const auto method=std::string(name)+" slot "+std::to_string(index);
            thunk=api(method,0,[this,method](Args) -> U32 {unsupported(method+" is not implemented");});
        }
        p.memory.store(table+U32(index*sizeof(U32)),thunk,32);
    }
    p.memory.protect(table,Memory::PAGE,Memory::Read);
    vtables.emplace(kind,table);
}

void Graphics9::install_root() {
    constexpr auto kind=Interface::root;
    constexpr auto name="IDirect3D9";
    std::array<U32,17> slots{};
    common_slots(kind,name,slots);
    const auto add=[&](unsigned index,const char* label,unsigned count,auto call) {
        slots[index]=method<IDirect3D9>(kind,name,label,count,std::move(call));
    };
    add(4,"GetAdapterCount",1,[](auto& root,Args){return root.GetAdapterCount();});
    add(5,"GetAdapterIdentifier",4,[this](auto& root,Args a) {
        static_assert(offsetof(D3DADAPTER_IDENTIFIER9,WHQLLevel)+sizeof(DWORD)==identifier_size32);
        if(a[2]&D3DENUM_WHQL_LEVEL)unsupported("network-based WHQL adapter queries");
        return output<D3DADAPTER_IDENTIFIER9>(a[3],[&](auto* data){return root.GetAdapterIdentifier(a[1],a[2],data);},identifier_size32);
    });
    add(6,"GetAdapterModeCount",3,[](auto& root,Args a){return root.GetAdapterModeCount(a[1],D3DFORMAT(a[2]));});
    static_assert(sizeof(D3DDISPLAYMODE)==16 && sizeof(D3DCAPS9)==304 && sizeof(D3DSURFACE_DESC)==32);
    add(7,"EnumAdapterModes",5,[this](auto& root,Args a) {
        return output<D3DDISPLAYMODE>(a[4],[&](auto* mode){return root.EnumAdapterModes(a[1],D3DFORMAT(a[2]),a[3],mode);});
    });
    add(8,"GetAdapterDisplayMode",3,[this](auto& root,Args a) {
        return output<D3DDISPLAYMODE>(a[2],[&](auto* mode){return root.GetAdapterDisplayMode(a[1],mode);});
    });
    add(9,"CheckDeviceType",6,[](auto& root,Args a){
        return U32(root.CheckDeviceType(a[1],D3DDEVTYPE(a[2]),D3DFORMAT(a[3]),D3DFORMAT(a[4]),BOOL(a[5])));
    });
    add(10,"CheckDeviceFormat",7,[](auto& root,Args a){
        return U32(root.CheckDeviceFormat(a[1],D3DDEVTYPE(a[2]),D3DFORMAT(a[3]),a[4],D3DRESOURCETYPE(a[5]),D3DFORMAT(a[6])));
    });
    add(11,"CheckDeviceMultiSampleType",7,[this](auto& root,Args a){
        if(a[6])p.memory.check(a[6],4,Memory::Write);
        DWORD quality{};
        const auto hr=root.CheckDeviceMultiSampleType(a[1],D3DDEVTYPE(a[2]),D3DFORMAT(a[3]),BOOL(a[4]),
            D3DMULTISAMPLE_TYPE(a[5]),a[6]?&quality:nullptr);
        if(SUCCEEDED(hr) && a[6])p.memory.store(a[6],quality,32);
        return U32(hr);
    });
    add(12,"CheckDepthStencilMatch",6,[](auto& root,Args a){
        return U32(root.CheckDepthStencilMatch(a[1],D3DDEVTYPE(a[2]),D3DFORMAT(a[3]),D3DFORMAT(a[4]),D3DFORMAT(a[5])));
    });
    add(13,"CheckDeviceFormatConversion",5,[](auto& root,Args a){
        return U32(root.CheckDeviceFormatConversion(a[1],D3DDEVTYPE(a[2]),D3DFORMAT(a[3]),D3DFORMAT(a[4])));
    });
    add(14,"GetDeviceCaps",4,[this](auto& root,Args a){
        return output<D3DCAPS9>(a[3],[&](auto* caps){return root.GetDeviceCaps(a[1],D3DDEVTYPE(a[2]),caps);});
    });
    add(16,"CreateDevice",7,[this](auto& root,Args a){
        p.memory.check(a[6],4,Memory::Write);
        p.memory.store(a[6],0,32);
        if(a[4]&D3DCREATE_ADAPTERGROUP_DEVICE)unsupported("multi-adapter presentation arrays");
        auto presentation=read_presentation(a[5]);
        if(!presentation)return U32(D3DERR_INVALIDCALL);
        const auto focus=window(a[3]);
        if(!focus && !presentation->native.hDeviceWindow)return U32(D3DERR_INVALIDCALL);
        IDirect3DDevice9* device=nullptr;
        const auto hr=root.CreateDevice(a[1],D3DDEVTYPE(a[2]),focus,a[4],&presentation->native,&device);
        write_presentation(a[5],*presentation);
        if(SUCCEEDED(hr)) {
            const auto token=wrap(Interface::device,device);
            object(token,Interface::device).focus_window=a[3];
            p.memory.store(a[6],token,32);
        }
        return U32(hr);
    });
    build_vtable(kind,name,slots);
}

void Graphics9::install_device() {
    constexpr auto kind=Interface::device;
    constexpr auto name="IDirect3DDevice9";
    std::array<U32,119> slots{};
    common_slots(kind,name,slots);
    const auto add=[&](unsigned index,const char* label,unsigned count,auto call) {
        slots[index]=method<IDirect3DDevice9>(kind,name,label,count,std::move(call));
    };
    add(3,"TestCooperativeLevel",1,[](auto& device,Args){return U32(device.TestCooperativeLevel());});
    add(4,"GetAvailableTextureMem",1,[](auto& device,Args){return device.GetAvailableTextureMem();});
    add(5,"EvictManagedResources",1,[](auto& device,Args){return U32(device.EvictManagedResources());});
    add(6,"GetDirect3D",2,[this](auto& device,Args a){
        p.memory.check(a[1],4,Memory::Write);
        IDirect3D9* root=nullptr;
        const auto hr=device.GetDirect3D(&root);
        p.memory.store(a[1],SUCCEEDED(hr)?wrap(Interface::root,root):0,32);
        return U32(hr);
    });
    add(7,"GetDeviceCaps",2,[this](auto& device,Args a){
        return output<D3DCAPS9>(a[1],[&](auto* caps){return device.GetDeviceCaps(caps);});
    });
    add(8,"GetDisplayMode",3,[this](auto& device,Args a){
        return output<D3DDISPLAYMODE>(a[2],[&](auto* mode){return device.GetDisplayMode(a[1],mode);});
    });
    add(9,"GetCreationParameters",2,[this](auto& device,Args a){
        p.memory.check(a[1],16,Memory::Write);
        D3DDEVICE_CREATION_PARAMETERS value{};
        const auto hr=device.GetCreationParameters(&value);
        if(SUCCEEDED(hr))write(a[1],std::array<U32,4>{value.AdapterOrdinal,U32(value.DeviceType),
            object(a[0],Interface::device).focus_window,value.BehaviorFlags});
        return U32(hr);
    });
    add(16,"Reset",2,[this](auto& device,Args a){
        auto presentation=read_presentation(a[1]);
        if(!presentation)return U32(D3DERR_INVALIDCALL);
        const auto hr=device.Reset(&presentation->native);
        write_presentation(a[1],*presentation);
        return U32(hr);
    });
    add(17,"Present",5,[this](auto& device,Args a){
        if(a[4])unsupported("Present dirty-region data");
        const auto source=a[1]?read<RECT>(a[1]):RECT{};
        const auto destination=a[2]?read<RECT>(a[2]):RECT{};
        const auto hr=device.Present(a[1]?&source:nullptr,a[2]?&destination:nullptr,window(a[3]),nullptr);
        if(SUCCEEDED(hr))++presents;
        return U32(hr);
    });
    add(18,"GetBackBuffer",5,[this](auto& device,Args a){
        p.memory.check(a[4],4,Memory::Write);
        IDirect3DSurface9* surface=nullptr;
        const auto hr=device.GetBackBuffer(a[1],a[2],D3DBACKBUFFER_TYPE(a[3]),&surface);
        p.memory.store(a[4],SUCCEEDED(hr)?wrap(Interface::surface,surface):0,32);
        return U32(hr);
    });
    add(41,"BeginScene",1,[](auto& device,Args){return U32(device.BeginScene());});
    add(42,"EndScene",1,[](auto& device,Args){return U32(device.EndScene());});
    add(43,"Clear",7,[this](auto& device,Args a){return clear_device(device,a);});
    add(64,"GetTexture",3,[this](auto& device,Args a){
        p.memory.check(a[2],4,Memory::Write);
        IDirect3DBaseTexture9* bound=nullptr;
        const auto hr=device.GetTexture(a[1],&bound);
        NativeOwner owner(bound);
        if(FAILED(hr) || !bound) {
            p.memory.store(a[2],0,32);
            return U32(hr);
        }
        void* texture=nullptr;
        if(FAILED(bound->QueryInterface(IID_IDirect3DTexture9,&texture)))
            unsupported("GetTexture returned a non-2D texture");
        p.memory.store(a[2],wrap(Interface::texture,static_cast<IDirect3DTexture9*>(texture)),32);
        return U32(hr);
    });
    add(65,"SetTexture",3,[this](auto& device,Args a){
        auto* texture=a[2]?static_cast<IDirect3DTexture9*>(object(a[2],Interface::texture).native):nullptr;
        return U32(device.SetTexture(a[1],texture));
    });
    build_vtable(kind,name,slots);
}

void Graphics9::install_surface() {
    constexpr auto kind=Interface::surface;
    constexpr auto name="IDirect3DSurface9";
    std::array<U32,17> slots{};
    common_slots(kind,name,slots);
    slots[3]=method<IDirect3DSurface9>(kind,name,"GetDevice",2,[this](auto& surface,Args a){
        p.memory.check(a[1],4,Memory::Write);
        IDirect3DDevice9* device=nullptr;
        const auto hr=surface.GetDevice(&device);
        p.memory.store(a[1],SUCCEEDED(hr)?wrap(Interface::device,device):0,32);
        return U32(hr);
    });
    slots[12]=method<IDirect3DSurface9>(kind,name,"GetDesc",2,[this](auto& surface,Args a){
        return output<D3DSURFACE_DESC>(a[1],[&](auto* desc){return surface.GetDesc(desc);});
    });
    slots[13]=api(std::string(name)+"::LockRect",4,[this](Args a){return lock_surface(object(a[0],Interface::surface),a);});
    slots[14]=api(std::string(name)+"::UnlockRect",1,[this](Args a){return unlock_surface(object(a[0],Interface::surface));});
    build_vtable(kind,name,slots);
}

void Graphics9::install_texture() {
    constexpr auto kind=Interface::texture;
    constexpr auto name="IDirect3DTexture9";
    std::array<U32,22> slots{};
    common_slots(kind,name,slots);
    const auto add=[&](unsigned index,const char* label,unsigned count,auto call) {
        slots[index]=method<IDirect3DTexture9>(kind,name,label,count,std::move(call));
    };
    add(3,"GetDevice",2,[this](auto& texture,Args a){
        p.memory.check(a[1],4,Memory::Write);
        IDirect3DDevice9* device=nullptr;
        const auto hr=texture.GetDevice(&device);
        p.memory.store(a[1],SUCCEEDED(hr)?wrap(Interface::device,device):0,32);
        return U32(hr);
    });
    add(10,"GetType",1,[](auto& texture,Args){return U32(texture.GetType());});
    add(11,"SetLOD",2,[](auto& texture,Args a){return texture.SetLOD(a[1]);});
    add(12,"GetLOD",1,[](auto& texture,Args){return texture.GetLOD();});
    add(13,"GetLevelCount",1,[](auto& texture,Args){return texture.GetLevelCount();});
    add(17,"GetLevelDesc",3,[this](auto& texture,Args a){
        return output<D3DSURFACE_DESC>(a[2],[&](auto* desc){return texture.GetLevelDesc(a[1],desc);});
    });
    add(18,"GetSurfaceLevel",3,[this](auto& texture,Args a){
        p.memory.check(a[2],4,Memory::Write);
        IDirect3DSurface9* surface=nullptr;
        const auto hr=texture.GetSurfaceLevel(a[1],&surface);
        p.memory.store(a[2],SUCCEEDED(hr)?wrap(Interface::surface,surface):0,32);
        return U32(hr);
    });
    build_vtable(kind,name,slots);
}

U32 Graphics9::create_texture_from_memory(Args a) {
    if(!a[0] || !a[1] || !a[2] || !a[3])return U32(D3DERR_INVALIDCALL);
    if(a[2]>max_texture_input_bytes)unsupported("texture input exceeds guest memory profile");
    auto* device=static_cast<IDirect3DDevice9*>(object(a[0],Interface::device).native);
    p.memory.check(a[3],4,Memory::Write);
    p.memory.check(a[1],a[2],Memory::Read);
    const auto& d3dx=d3dx9_library();
    if(!d3dx.create)unsupported("System32 D3DX9_42 texture loader unavailable");

    std::vector<std::uint8_t> bytes;
    try {bytes.resize(a[2]);}
    catch(const std::bad_alloc&) {return U32(E_OUTOFMEMORY);}
    p.memory.copy_out(a[1],bytes);
    IDirect3DTexture9* texture=nullptr;
    const auto hr=d3dx.create(device,bytes.data(),a[2],&texture);
    NativeOwner owner(texture);
    if(SUCCEEDED(hr)) {
        if(!owner)return U32(E_FAIL);
        p.memory.store(a[3],wrap(Interface::texture,owner.release()),32);
    }
    return U32(hr);
}

void Graphics9::install_d3dx_buffer() {
    constexpr auto kind=Interface::d3dx_buffer;
    constexpr auto name="ID3DXBuffer";
    std::array<U32,5> slots{};
    common_slots(kind,name,slots);
    slots[3]=api(std::string(name)+"::GetBufferPointer",1,[this](Args a){return get_buffer_pointer(a);});
    slots[4]=method<NativeD3dxBuffer>(kind,name,"GetBufferSize",1,
        [](auto& buffer,Args){return U32(buffer.GetBufferSize());});
    build_vtable(kind,name,slots);
}

U32 Graphics9::get_buffer_pointer(Args a) {
    auto& value=object(a[0],Interface::d3dx_buffer);
    if(value.guest_buffer)return value.guest_buffer;
    auto& buffer=*static_cast<NativeD3dxBuffer*>(value.native);
    auto* bytes=static_cast<std::uint8_t*>(buffer.GetBufferPointer());
    const auto size=buffer.GetBufferSize();
    if(!bytes || !size)return 0;
    value.guest_buffer=p.map_external_bytes(std::span(bytes,std::size_t(size)));
    return value.guest_buffer;
}

ReflectionInput Graphics9::read_shader(U32 address) {
    const auto version=read<DWORD>(address);
    const auto shader_type=version>>16;
    if(shader_type!=0xfffe && shader_type!=0xffff)return {no_shader_table,{}};
    const auto major=(version>>8)&0xff;
    const auto limit=std::min<std::uint64_t>(max_shader_words,(0x100000000ull-address)/4);
    for(U32 index=1;index<limit;) {
        const auto instruction=read<DWORD>(address+index*4);
        const auto opcode=instruction&0xffff;
        if(opcode==0xffff)return {no_shader_table,{}};
        if(opcode==0xfffe) {
            const auto length=(instruction>>16)&0x7fff;
            if(length>=limit-index)return {no_shader_table,{}};
            if(length && read<DWORD>(address+(index+1)*4)==0x42415443) {
                std::vector<DWORD> shader(length+3);
                shader[0]=version;
                shader[1]=instruction;
                p.memory.copy_out(address+(index+1)*4,
                    std::span(reinterpret_cast<std::uint8_t*>(shader.data()+2),std::size_t(length)*4));
                shader.back()=0x0000ffff;
                if(!ShaderMetadata(std::span(shader).subspan(3,length-1)).valid())
                    return {no_shader_table,{}};
                return {0,std::move(shader)};
            }
            index+=1+length;
        } else {
            if(major<2 || major>3)unsupported("shader reflection scan requires shader model 2 or 3");
            index+=1+((instruction>>24)&0xf);
        }
    }
    return {no_shader_table,{}};
}

U32 Graphics9::reflect_shader(Args a) {
    if(!a[2])return U32(D3DERR_INVALIDCALL);
    p.memory.store(a[2],0,32);
    if(!a[0])return U32(D3DERR_INVALIDCALL);
    const auto shader=read_shader(a[0]);
    if(shader.status)return shader.status;
    const auto& d3dx=d3dx9_library();
    if(!d3dx.reflect)unsupported("System32 D3DX9_42 shader reflection unavailable");
    NativeD3dxTable* table=nullptr;
    const auto hr=d3dx.reflect(shader.shader.data(),a[1],&table);
    NativeOwner owner(table);
    if(SUCCEEDED(hr)) {
        if(!owner)return U32(E_FAIL);
        auto handles=std::make_unique<TableHandles>();
        handles->large_address_aware=(a[1]&d3dx_large_address_aware)!=0;
        const auto token=wrap(Interface::d3dx_table,owner.release());
        object(token,Interface::d3dx_table).handles=std::move(handles);
        p.memory.store(a[2],token,32);
    }
    return U32(hr);
}

U32 Graphics9::table_buffer(Object& value) {
    if(value.guest_buffer)return value.guest_buffer;
    auto* table=static_cast<NativeD3dxTable*>(value.native);
    const auto size=table->GetBufferSize();
    const auto* bytes=static_cast<const std::uint8_t*>(table->GetBufferPointer());
    if(!bytes || !size)return 0;
    const auto buffer=p.allocate_bytes(size);
    try {
        p.memory.copy_in(buffer,std::span(bytes,std::size_t(size)));
        p.memory.protect(buffer,size,Memory::Read);
    } catch(...) {
        p.memory.release(buffer);
        throw;
    }
    value.guest_buffer=buffer;
    return buffer;
}

U32 Graphics9::table_pointer(Object& value,const void* pointer) {
    if(!pointer)return 0;
    auto* table=static_cast<NativeD3dxTable*>(value.native);
    const auto address=reinterpret_cast<std::uintptr_t>(pointer);
    const auto base=reinterpret_cast<std::uintptr_t>(table->GetBufferPointer());
    if(address<base || address-base>=table->GetBufferSize())
        unsupported("shader reflection returned a pointer outside its metadata");
    return table_buffer(value)+U32(address-base);
}

U32 Graphics9::table_handle(Object& value,NativeConstant pointer) {
    if(!pointer)return 0;
    auto& handles=*value.handles;
    const auto found=std::find(handles.native.begin(),handles.native.end(),pointer);
    if(found!=handles.native.end())return handles.guest_base+U32(found-handles.native.begin())*4;
    if(handles.native.size()>=max_table_handles)unsupported("shader reflection handle budget exhausted");
    if(!handles.guest_base)handles.guest_base=p.allocate_bytes(max_table_handles*4,Memory::Read);
    handles.native.push_back(pointer);
    return handles.guest_base+U32(handles.native.size()-1)*4;
}

NativeConstant Graphics9::native_handle(Object& value,U32 handle) {
    if(!handle)return nullptr;
    const auto& handles=*value.handles;
    const auto offset=handle-handles.guest_base;
    if(handles.guest_base && offset%4==0 && offset/4<handles.native.size())
        return handles.native[offset/4];
    if(handles.large_address_aware)return nullptr;
    const auto name=p.read_string(handle,4096);
    return static_cast<NativeD3dxTable*>(value.native)->GetConstantByName(nullptr,name.c_str());
}

void Graphics9::install_d3dx_table() {
    constexpr auto kind=Interface::d3dx_table;
    constexpr auto name="ID3DXConstantTable";
    std::array<U32,27> slots{};
    common_slots(kind,name,slots);
    slots[3]=api(std::string(name)+"::GetBufferPointer",1,[this](Args a){return table_buffer(object(a[0],kind));});
    slots[4]=method<NativeD3dxTable>(kind,name,"GetBufferSize",1,
        [](auto& table,Args){return U32(table.GetBufferSize());});
    slots[5]=method<NativeD3dxTable>(kind,name,"GetDesc",2,[this](auto& table,Args a) {
        if(!a[1])return U32(D3DERR_INVALIDCALL);
        p.memory.check(a[1],12,Memory::Write);
        TableDesc desc{};
        const auto hr=table.GetDesc(&desc);
        if(SUCCEEDED(hr))write(a[1],std::array<U32,3>{
            table_pointer(object(a[0],kind),desc.creator),desc.version,desc.constants});
        return U32(hr);
    });
    slots[6]=method<NativeD3dxTable>(kind,name,"GetConstantDesc",4,[this](auto& table,Args a) {
        auto& value=object(a[0],kind);
        const auto handle=native_handle(value,a[1]);
        if(!handle)return U32(D3DERR_INVALIDCALL);
        UINT count=1;
        if(a[3])p.memory.check(a[3],4,Memory::Write);
        if(a[2])p.memory.check(a[2],48,Memory::Write);
        ConstantDesc desc{};
        const auto hr=table.GetConstantDesc(handle,a[2]?&desc:nullptr,a[3]?&count:nullptr);
        if(a[3])write(a[3],U32(count));
        if(SUCCEEDED(hr) && a[2] && count) {
            std::array<U32,12> fields{};
            std::copy(desc.fields.begin(),desc.fields.end(),fields.begin()+1);
            fields[0]=table_pointer(value,desc.name);
            fields[11]=table_pointer(value,desc.defaults);
            write(a[2],fields);
        }
        return U32(hr);
    });
    slots[7]=method<NativeD3dxTable>(kind,name,"GetSamplerIndex",2,[this](auto& table,Args a) {
        const auto handle=native_handle(object(a[0],kind),a[1]);
        return handle?U32(table.GetSamplerIndex(handle)):0xffffffffu;
    });
    slots[8]=method<NativeD3dxTable>(kind,name,"GetConstant",3,[this](auto& table,Args a) {
        auto& value=object(a[0],kind);
        const auto parent=native_handle(value,a[1]);
        return (a[1] && !parent)?0u:table_handle(value,table.GetConstant(parent,a[2]));
    });
    slots[9]=method<NativeD3dxTable>(kind,name,"GetConstantByName",3,[this](auto& table,Args a) {
        auto& value=object(a[0],kind);
        const auto parent=native_handle(value,a[1]);
        if(!a[2] || (a[1] && !parent))return 0u;
        const auto constant=p.read_string(a[2],4096);
        return table_handle(value,table.GetConstantByName(parent,constant.c_str()));
    });
    slots[10]=method<NativeD3dxTable>(kind,name,"GetConstantElement",3,[this](auto& table,Args a) {
        auto& value=object(a[0],kind);
        const auto handle=native_handle(value,a[1]);
        return handle?table_handle(value,table.GetConstantElement(handle,a[2])):0u;
    });
    build_vtable(kind,name,slots);
}

U32 Graphics9::save_texture_to_memory(Args a) {
    if(!a[0] || !a[2])return U32(D3DERR_INVALIDCALL);
    auto* texture=static_cast<IDirect3DTexture9*>(object(a[2],Interface::texture).native);
    p.memory.check(a[0],4,Memory::Write);
    std::array<PALETTEENTRY,256> palette{};
    if(a[3])palette=read<decltype(palette)>(a[3]);
    const auto& d3dx=d3dx9_library();
    if(!d3dx.save)unsupported("System32 D3DX9_42 texture exporter unavailable");

    NativeD3dxBuffer* buffer=nullptr;
    const auto hr=d3dx.save(&buffer,a[1],texture,a[3]?palette.data():nullptr);
    NativeOwner owner(buffer);
    if(SUCCEEDED(hr)) {
        if(!owner)return U32(E_FAIL);
        if(buffer->GetBufferSize()>max_texture_export_bytes)
            unsupported("texture output exceeds guest memory profile");
        p.memory.store(a[0],wrap(Interface::d3dx_buffer,owner.release()),32);
    }
    return U32(hr);
}

void Graphics9::install() {
    api("D3DXGetShaderConstantTableEx",3,[this](Args a){
        return reflect_shader(a);
    },"d3dx9_42.dll");
    api("D3DXSaveTextureToFileInMemory",4,[this](Args a){
        return save_texture_to_memory(a);
    },"d3dx9_42.dll");
    api("D3DXCreateTextureFromFileInMemory",4,[this](Args a){
        return create_texture_from_memory(a);
    },"d3dx9_42.dll");
    // Register the factory before load; instantiate guest interfaces lazily.
    api("Direct3DCreate9",1,[this](Args a){
        auto* root=::Direct3DCreate9(a[0]);
        if(!root)return 0u;
        return wrap(Interface::root,root);
    });
}

void Graphics9::shutdown() noexcept {
    if(stopped)return;
    stopped=true;
    if(GetCurrentThreadId()!=thread)return;
    for(auto& [token,value]:objects) {
        (void)token;
        if(value.guest_buffer) {
            try {p.memory.release(value.guest_buffer);} catch(...) {}
        }
        if(value.handles && value.handles->guest_base) {
            try {p.memory.release(value.handles->guest_base);} catch(...) {}
        }
        if(value.locked_pixels) {
            static_cast<IDirect3DSurface9*>(value.native)->UnlockRect();
            try {p.memory.release(value.locked_pixels);} catch(...) {}
        }
    }
    for(auto entry=objects.rbegin();entry!=objects.rend();++entry) {
        auto& value=entry->second;
        if(!value.native)continue;
        for(U32 ref=0;ref<value.references;++ref)value.native->Release();
    }
    objects.clear();
}

std::string Graphics9::report() const {
    std::ostringstream report;
    report<<"{\"backend\":\"native-d3d9\",\"roots_created\":"<<adapters_created
        <<",\"devices_created\":"<<devices_created<<",\"surfaces_wrapped\":"<<surfaces_wrapped
        <<",\"textures_wrapped\":"<<textures_wrapped
        <<",\"buffers_wrapped\":"<<buffers_wrapped
        <<",\"clears\":"<<clears<<",\"presents\":"<<presents<<",\"locks\":"<<locks
        <<",\"unlocks\":"<<unlocks<<'}';
    return report.str();
}
}

std::unique_ptr<Direct3D9Backend> install_direct3d9(Process& process) {
    return std::make_unique<Graphics9>(process);
}
#endif
}
