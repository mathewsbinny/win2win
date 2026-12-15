#include "d3d11_host.hpp"
#include "dxgi_host.hpp"
#include "win2win/process.hpp"

#ifdef _WIN32
#include "boundary_profile.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11.h>

#include <array>
#include <bit>
#include <map>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wr {
namespace {

constexpr char d3d11_dll[]="d3d11.dll";
constexpr GUID unknown_iid{0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
constexpr U32 input_limit=128*1024*1024;

struct Library {
    HMODULE module;
    explicit Library(const wchar_t* name):module(::LoadLibraryExW(name,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32)) {}
    ~Library(){if(module)::FreeLibrary(module);}
    template<class T>T get(const char* name) const {
        return module?reinterpret_cast<T>(::GetProcAddress(module,name)):nullptr;
    }
};

struct NativeRelease {void operator()(IUnknown* pointer)const {if(pointer)pointer->Release();}};
using Owner=std::unique_ptr<IUnknown,NativeRelease>;
using Args=std::span<const U32>;

enum class Kind {
    device11,context11,texture11,texture3d11,buffer11,rtv11,srv11,dsv11,
    input11,vertex11,pixel11,geometry11,compute11,sampler11,raster11,blend11,depth11,query11,count
};
static_assert(sizeof(D3D11_TEXTURE2D_DESC)==44);
static_assert(sizeof(D3D11_TEXTURE3D_DESC)==36);
static_assert(sizeof(D3D11_BUFFER_DESC)==24);
static_assert(sizeof(D3D11_VIEWPORT)==24);
static_assert(sizeof(D3D11_RECT)==16);
static_assert(sizeof(D3D11_SAMPLER_DESC)==52);
static_assert(sizeof(D3D11_RASTERIZER_DESC)==40);
static_assert(sizeof(D3D11_BLEND_DESC)==264);
static_assert(sizeof(D3D11_DEPTH_STENCIL_DESC)==52);
static_assert(sizeof(D3D11_QUERY_DESC)==8);
static_assert(sizeof(D3D11_BOX)==24);
static_assert(sizeof(D3D11_RENDER_TARGET_VIEW_DESC)==20);
static_assert(sizeof(D3D11_SHADER_RESOURCE_VIEW_DESC)==24);
static_assert(sizeof(D3D11_DEPTH_STENCIL_VIEW_DESC)==24);
constexpr std::size_t count=std::size_t(Kind::count);

// These formats have one fixed-size texel or compression block. Planar and
// packed video formats need their own row layout before they can be copied.
struct TextureBlock {U32 width,height,bytes;};

TextureBlock texture_block(DXGI_FORMAT format) {
    if(format>=DXGI_FORMAT_R32G32B32A32_TYPELESS && format<=DXGI_FORMAT_R32G32B32A32_SINT)return {1,1,16};
    if(format>=DXGI_FORMAT_R32G32B32_TYPELESS && format<=DXGI_FORMAT_R32G32B32_SINT)return {1,1,12};
    if(format>=DXGI_FORMAT_R16G16B16A16_TYPELESS && format<=DXGI_FORMAT_X32_TYPELESS_G8X24_UINT)return {1,1,8};
    if(format>=DXGI_FORMAT_R10G10B10A2_TYPELESS && format<=DXGI_FORMAT_X24_TYPELESS_G8_UINT)return {1,1,4};
    if(format>=DXGI_FORMAT_R8G8_TYPELESS && format<=DXGI_FORMAT_R16_SINT)return {1,1,2};
    if(format>=DXGI_FORMAT_R8_TYPELESS && format<=DXGI_FORMAT_A8_UNORM)return {1,1,1};
    if(format==DXGI_FORMAT_R1_UNORM)return {8,1,1};
    if(format==DXGI_FORMAT_R9G9B9E5_SHAREDEXP)return {1,1,4};
    if(format>=DXGI_FORMAT_BC1_TYPELESS && format<=DXGI_FORMAT_BC1_UNORM_SRGB)return {4,4,8};
    if(format>=DXGI_FORMAT_BC2_TYPELESS && format<=DXGI_FORMAT_BC3_UNORM_SRGB)return {4,4,16};
    if(format>=DXGI_FORMAT_BC4_TYPELESS && format<=DXGI_FORMAT_BC4_SNORM)return {4,4,8};
    if(format>=DXGI_FORMAT_BC5_TYPELESS && format<=DXGI_FORMAT_BC5_SNORM)return {4,4,16};
    if(format==DXGI_FORMAT_B5G6R5_UNORM || format==DXGI_FORMAT_B5G5R5A1_UNORM ||
       format==DXGI_FORMAT_B4G4R4A4_UNORM)return {1,1,2};
    if(format>=DXGI_FORMAT_B8G8R8A8_UNORM && format<=DXGI_FORMAT_B8G8R8X8_UNORM_SRGB)return {1,1,4};
    if(format>=DXGI_FORMAT_BC6H_TYPELESS && format<=DXGI_FORMAT_BC7_UNORM_SRGB)return {4,4,16};
    return {};
}

class Direct3D11 final : public D3d11Host {
    struct SubresourceMap {
        U32 buffer{};
        Owner context{};
        void* native_data{};
        std::size_t bytes{};
        std::uint8_t pool_bucket{0xffu};
        bool write_back{false};
    };
    struct Object {
        Kind kind;
        Owner native;
        U32 refs{1},buffer{};
        std::map<U32,SubresourceMap> mappings;
    };
    Process& p;
    DxgiAdapterLookup find_adapter;
    std::array<U32,count> tables{};
    std::map<U32,Object> objects;
    struct NativeKey {
        void* ptr{};
        Kind kind{};
        bool operator==(const NativeKey&) const noexcept=default;
    };
    struct NativeKeyHash {
        std::size_t operator()(const NativeKey& k) const noexcept {
            return std::hash<void*>{}(k.ptr) ^ (std::size_t(k.kind) * 0x9e3779b97f4a7c15ull);
        }
    };
    std::unordered_map<NativeKey,U32,NativeKeyHash> native_to_token;
    std::vector<U32> free_tokens;
    std::vector<U32> token_slabs;
    std::array<std::vector<U32>,13> transfer_pool; // buckets 0..12 => 4 KiB .. 16 MiB
    static std::optional<std::uint8_t> transfer_bucket_for(std::size_t bytes) noexcept {
        if(bytes>(16u<<20))return std::nullopt;
        std::uint8_t b=0;
        std::size_t cap=4096u;
        while(cap<bytes && b<12u){cap<<=1;++b;}
        return b;
    }
    U32 acquire_transfer_window(std::uint8_t b) {
        auto& fl=transfer_pool[b];
        if(!fl.empty()){const U32 v=fl.back();fl.pop_back();return v;}
        return p.allocate_bytes(U32(4096u<<b));
    }
    void release_transfer_window(std::uint8_t b,U32 va) {
        auto& fl=transfer_pool[b];
        if(fl.size()<8u)fl.push_back(va);
        else p.memory.release(va);
    }
    U32 alloc_token() {
        if(free_tokens.empty()) {
            const U32 slab=p.allocate_bytes(65536u);
            token_slabs.push_back(slab);
            free_tokens.reserve(4096u);
            for(U32 off=65536u;off>0;off-=16u)free_tokens.push_back(slab+off-16u);
        }
        const U32 tok=free_tokens.back();
        free_tokens.pop_back();
        return tok;
    }
    void free_token(U32 tok) {
        p.memory.store(tok,0u,32);
        free_tokens.push_back(tok);
    }

    Object& object(U32 token,Kind kind) {
        const auto entry=objects.find(token);
        if(entry==objects.end() || entry->second.kind!=kind)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid Direct3D object");
        return entry->second;
    }

    template<class T>T& get(U32 token,Kind kind) {
        return *static_cast<T*>(object(token,kind).native.get());
    }

    template<class T>T* get_optional(U32 token,Kind kind) {
        return token?&get<T>(token,kind):nullptr;
    }

    U32 wrap(Kind kind,Owner native) {
        if(!native)return 0;
        const NativeKey key{native.get(),kind};
        if(const auto found=native_to_token.find(key); found!=native_to_token.end()) {
            ++objects.at(found->second).refs;
            return found->second;
        }
        if(objects.size()>=65536)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"Direct3D object limit exceeded");
        const auto token=alloc_token();
        try {
            p.memory.store(token,tables[std::size_t(kind)],32);
            objects.emplace(token,Object{kind,std::move(native)});
            native_to_token.emplace(key,token);
        } catch(...) {
            native_to_token.erase(key);
            objects.erase(token);
            free_token(token);
            throw;
        }
        return token;
    }

    U32 release(U32 token,Kind kind) {
        auto& entry=object(token,kind);
        const auto remaining=--entry.refs;
        if(!remaining) {
            while(!entry.mappings.empty())unmap_subresource(entry,entry.mappings.begin()->first);
            if(entry.buffer)p.memory.release(entry.buffer);
            native_to_token.erase(NativeKey{entry.native.get(),kind});
            free_token(token);
            objects.erase(token);
        }
        return remaining;
    }

    static bool is_view_base(const GUID& iid) {
        return IsEqualGUID(iid,__uuidof(ID3D11View)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
    }

    static bool matches(Kind kind,const GUID& iid) {
        if(IsEqualGUID(iid,unknown_iid))return true;
        switch(kind) {
        case Kind::device11:return IsEqualGUID(iid,__uuidof(ID3D11Device));
        case Kind::context11:return IsEqualGUID(iid,__uuidof(ID3D11DeviceContext)) ||
                                    IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::texture11:return IsEqualGUID(iid,__uuidof(ID3D11Resource)) ||
            IsEqualGUID(iid,__uuidof(ID3D11DeviceChild)) || IsEqualGUID(iid,__uuidof(ID3D11Texture2D));
        case Kind::texture3d11:return IsEqualGUID(iid,__uuidof(ID3D11Resource)) ||
            IsEqualGUID(iid,__uuidof(ID3D11DeviceChild)) || IsEqualGUID(iid,__uuidof(ID3D11Texture3D));
        case Kind::buffer11:return IsEqualGUID(iid,__uuidof(ID3D11Buffer)) ||
            IsEqualGUID(iid,__uuidof(ID3D11Resource)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::rtv11:return IsEqualGUID(iid,__uuidof(ID3D11RenderTargetView)) || is_view_base(iid);
        case Kind::srv11:return IsEqualGUID(iid,__uuidof(ID3D11ShaderResourceView)) || is_view_base(iid);
        case Kind::dsv11:return IsEqualGUID(iid,__uuidof(ID3D11DepthStencilView)) || is_view_base(iid);
        case Kind::input11:return IsEqualGUID(iid,__uuidof(ID3D11InputLayout)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::vertex11:return IsEqualGUID(iid,__uuidof(ID3D11VertexShader)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::pixel11:return IsEqualGUID(iid,__uuidof(ID3D11PixelShader)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::geometry11:return IsEqualGUID(iid,__uuidof(ID3D11GeometryShader)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::compute11:return IsEqualGUID(iid,__uuidof(ID3D11ComputeShader)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::sampler11:return IsEqualGUID(iid,__uuidof(ID3D11SamplerState)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::raster11:return IsEqualGUID(iid,__uuidof(ID3D11RasterizerState)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::blend11:return IsEqualGUID(iid,__uuidof(ID3D11BlendState)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::depth11:return IsEqualGUID(iid,__uuidof(ID3D11DepthStencilState)) || IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        case Kind::query11:return IsEqualGUID(iid,__uuidof(ID3D11Query)) || IsEqualGUID(iid,__uuidof(ID3D11Asynchronous)) ||
                                  IsEqualGUID(iid,__uuidof(ID3D11DeviceChild));
        default:return false;
        }
    }

    U32 query(Kind kind,Args a) {
        auto& entry=object(a[0],kind);
        if(!a[1] || !a[2])return U32(E_POINTER);
        GUID iid{};
        p.memory.copy_out(a[1],{reinterpret_cast<std::uint8_t*>(&iid),sizeof(iid)});
        const auto good=matches(kind,iid);
        p.memory.store(a[2],good?a[0]:0,32);
        if(good)++entry.refs;
        return good?U32(S_OK):U32(E_NOINTERFACE);
    }

    template<class T>void structure(U32 address,const T& value) {
        p.memory.copy_in(address,{reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)});
    }

    template<class T>void read_structure(U32 address,T& value) {
        p.memory.copy_out(address,{reinterpret_cast<std::uint8_t*>(&value),sizeof(value)});
    }

    template<class T>U32 get_device(T& child,U32 address) {
        p.memory.check(address,4,Memory::Write);
        ID3D11Device* device=nullptr;
        child.GetDevice(&device);
        p.memory.store(address,wrap(Kind::device11,Owner(device)),32);
        return 0;
    }

    U32 device11(Args a) {
        if(a[2] || a[5]>32 || (a[5] && !a[4]))return U32(E_INVALIDARG);
        auto* adapter=a[0]?find_adapter(a[0]):nullptr;
        if(a[0] && !adapter)return U32(E_INVALIDARG);
        if(a[7])p.memory.check(a[7],4,Memory::Write);
        if(a[8])p.memory.check(a[8],4,Memory::Write);
        if(a[9])p.memory.check(a[9],4,Memory::Write);
        static const Library api(L"d3d11.dll");
        const auto create=api.get<decltype(&::D3D11CreateDevice)>("D3D11CreateDevice");
        if(!create)return U32(E_NOINTERFACE);
        std::array<D3D_FEATURE_LEVEL,32> levels{};
        for(U32 index=0;index<a[5];++index)levels[index]=D3D_FEATURE_LEVEL(p.memory.load(a[4]+index*4,32));
        ID3D11Device* device=nullptr;
        ID3D11DeviceContext* context=nullptr;
        D3D_FEATURE_LEVEL chosen{};
        const auto hr=create(adapter,D3D_DRIVER_TYPE(a[1]),nullptr,a[3],a[4]?levels.data():nullptr,a[5],
                             a[6],a[7]?&device:nullptr,a[8]?&chosen:nullptr,a[9]?&context:nullptr);
        Owner device_owner(device), context_owner(context);
        const auto device_ref=wrap(Kind::device11,std::move(device_owner));
        U32 context_ref{};
        try {
            context_ref=wrap(Kind::context11,std::move(context_owner));
        } catch(...) {
            if(device_ref)release(device_ref,Kind::device11);
            throw;
        }
        if(a[7])p.memory.store(a[7],device_ref,32);
        if(a[8] && SUCCEEDED(hr))p.memory.store(a[8],U32(chosen),32);
        if(a[9])p.memory.store(a[9],context_ref,32);
        return U32(hr);
    }

    U32 create_buffer(Args a) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        D3D11_BUFFER_DESC desc{};
        if(a[1])read_structure(a[1],desc);
        if(a[3])p.memory.check(a[3],4,Memory::Write);
        D3D11_SUBRESOURCE_DATA initial{};
        std::vector<std::uint8_t> bytes;
        if(a[2] && a[1]) {
            std::array<U32,3> guest_initial{};
            read_structure(a[2],guest_initial);
            if(guest_initial[0] && desc.ByteWidth) {
                if(desc.ByteWidth>input_limit)return U32(E_INVALIDARG);
                p.memory.check(guest_initial[0],desc.ByteWidth,Memory::Read);
                bytes.resize(desc.ByteWidth);
                p.memory.copy_out(guest_initial[0],bytes);
                record_boundary_payload(p,{.from_guest=bytes.size()});
                initial.pSysMem=bytes.data();
            }
            initial.SysMemPitch=guest_initial[1];
            initial.SysMemSlicePitch=guest_initial[2];
        }
        ID3D11Buffer* buffer=nullptr;
        const auto hr=device.CreateBuffer(a[1]?&desc:nullptr,a[2]?&initial:nullptr,a[3]?&buffer:nullptr);
        if(a[3])p.memory.store(a[3],wrap(Kind::buffer11,Owner(buffer)),32);
        return U32(hr);
    }

    template<class Shader>
    U32 create_shader(Args a,Kind kind,HRESULT (STDMETHODCALLTYPE ID3D11Device::*create)(
                      const void*,SIZE_T,ID3D11ClassLinkage*,Shader**)) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        if(!a[1] || !a[2] || a[2]>input_limit || a[3])return U32(E_INVALIDARG);
        if(a[4])p.memory.check(a[4],4,Memory::Write);
        p.memory.check(a[1],a[2],Memory::Read);
        std::vector<std::uint8_t> code(a[2]);
        p.memory.copy_out(a[1],code);
        Shader* shader=nullptr;
        const auto hr=(device.*create)(code.data(),code.size(),nullptr,a[4]?&shader:nullptr);
        if(a[4])p.memory.store(a[4],wrap(kind,Owner(shader)),32);
        return U32(hr);
    }

    U32 create_input_layout(Args a) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        constexpr U32 max_elements=D3D11_IA_VERTEX_INPUT_STRUCTURE_ELEMENT_COUNT;
        constexpr U32 guest_element_bytes=28;
        if(a[2]>max_elements || (a[2] && !a[1]) || !a[3] || !a[4] || a[4]>input_limit)
            return U32(E_INVALIDARG);
        if(a[5])p.memory.check(a[5],4,Memory::Write);
        if(a[2])p.memory.check(a[1],a[2]*guest_element_bytes,Memory::Read);
        std::array<std::string,max_elements> names;
        std::array<D3D11_INPUT_ELEMENT_DESC,max_elements> elements{};
        for(U32 i=0;i<a[2];++i) {
            std::array<U32,7> guest{};
            read_structure(a[1]+i*guest_element_bytes,guest);
            if(!guest[0])return U32(E_INVALIDARG);
            names[i]=p.read_string(guest[0],4096);
            elements[i]={names[i].c_str(),guest[1],DXGI_FORMAT(guest[2]),guest[3],guest[4],
                         D3D11_INPUT_CLASSIFICATION(guest[5]),guest[6]};
        }
        p.memory.check(a[3],a[4],Memory::Read);
        std::vector<std::uint8_t> code(a[4]);
        p.memory.copy_out(a[3],code);
        ID3D11InputLayout* layout=nullptr;
        const auto hr=device.CreateInputLayout(a[1]?elements.data():nullptr,a[2],code.data(),code.size(),
                                               a[5]?&layout:nullptr);
        if(a[5])p.memory.store(a[5],wrap(Kind::input11,Owner(layout)),32);
        return U32(hr);
    }

    template<class T,class Desc>
    U32 create_device_object(Args a,Kind kind,HRESULT (STDMETHODCALLTYPE ID3D11Device::*create)(const Desc*,T**)) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        Desc desc{};
        if(a[1])read_structure(a[1],desc);
        if(a[2])p.memory.check(a[2],4,Memory::Write);
        T* result=nullptr;
        const auto hr=(device.*create)(a[1]?&desc:nullptr,a[2]?&result:nullptr);
        if(a[2])p.memory.store(a[2],wrap(kind,Owner(result)),32);
        return U32(hr);
    }

    U32 create_texture2d(Args a) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        D3D11_TEXTURE2D_DESC desc{};
        if(a[1])read_structure(a[1],desc);
        if(a[3])p.memory.check(a[3],4,Memory::Write);
        std::vector<D3D11_SUBRESOURCE_DATA> initial;
        std::vector<std::vector<std::uint8_t>> data;
        if(a[1] && a[2]) {
            const auto full_mips=U32(std::bit_width(std::max(desc.Width,desc.Height)));
            const auto mips=desc.MipLevels?desc.MipLevels:full_mips;
            const auto block=texture_block(desc.Format);
            if(!desc.Width || !desc.Height || !desc.ArraySize ||
               desc.Width>D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION || desc.Height>D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION ||
               desc.ArraySize>D3D11_REQ_TEXTURE2D_ARRAY_AXIS_DIMENSION || mips>full_mips ||
               desc.SampleDesc.Count!=1 || desc.Format==DXGI_FORMAT_UNKNOWN)
                return U32(E_INVALIDARG);
            if(!block.bytes)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unsupported D3D11 texture initial data format");
            const auto subresources=mips*desc.ArraySize;
            constexpr U32 guest_initial_bytes=3*sizeof(U32);
            p.memory.check(a[2],subresources*guest_initial_bytes,Memory::Read);
            initial.resize(subresources);
            data.resize(subresources);
            std::uint64_t copied=0;
            for(U32 i=0;i<subresources;++i) {
                std::array<U32,3> guest{};
                read_structure(a[2]+i*guest_initial_bytes,guest);
                const auto mip=i%mips;
                const auto width=std::max(1u,desc.Width>>mip);
                const auto height=std::max(1u,desc.Height>>mip);
                const auto row_bytes=((width+block.width-1)/block.width)*block.bytes;
                const auto rows=(height+block.height-1)/block.height;
                const auto bytes=std::uint64_t(guest[1])*(rows-1)+row_bytes;
                if(!guest[0] || (rows>1 && guest[1]<row_bytes) || bytes>input_limit-copied)
                    return U32(E_INVALIDARG);
                p.memory.check(guest[0],std::size_t(bytes),Memory::Read);
                data[i].resize(std::size_t(bytes));
                p.memory.copy_out(guest[0],data[i]);
                record_boundary_payload(p,{.from_guest=bytes});
                initial[i]={data[i].data(),guest[1],guest[2]};
                copied+=bytes;
            }
        }
        ID3D11Texture2D* texture=nullptr;
        const auto hr=device.CreateTexture2D(a[1]?&desc:nullptr,initial.empty()?nullptr:initial.data(),
                                           a[3]?&texture:nullptr);
        if(a[3])p.memory.store(a[3],wrap(Kind::texture11,Owner(texture)),32);
        return U32(hr);
    }

    U32 create_texture3d(Args a) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        D3D11_TEXTURE3D_DESC desc{};
        if(a[1])read_structure(a[1],desc);
        if(a[3])p.memory.check(a[3],4,Memory::Write);
        std::vector<D3D11_SUBRESOURCE_DATA> initial;
        std::vector<std::vector<std::uint8_t>> data;
        if(a[1] && a[2]) {
            const auto full_mips=U32(std::bit_width(std::max({desc.Width,desc.Height,desc.Depth})));
            const auto mips=desc.MipLevels?desc.MipLevels:full_mips;
            const auto block=texture_block(desc.Format);
            if(!desc.Width || !desc.Height || !desc.Depth ||
               desc.Width>D3D11_REQ_TEXTURE3D_U_V_OR_W_DIMENSION ||
               desc.Height>D3D11_REQ_TEXTURE3D_U_V_OR_W_DIMENSION ||
               desc.Depth>D3D11_REQ_TEXTURE3D_U_V_OR_W_DIMENSION ||
               mips>full_mips || desc.Format==DXGI_FORMAT_UNKNOWN)
                return U32(E_INVALIDARG);
            if(!block.bytes)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unsupported D3D11 3D texture initial data format");
            constexpr U32 guest_initial_bytes=3*sizeof(U32);
            p.memory.check(a[2],mips*guest_initial_bytes,Memory::Read);
            initial.resize(mips);
            data.resize(mips);
            std::uint64_t copied=0;
            for(U32 mip=0;mip<mips;++mip) {
                std::array<U32,3> guest{};
                read_structure(a[2]+mip*guest_initial_bytes,guest);
                const auto width=std::max(1u,desc.Width>>mip);
                const auto height=std::max(1u,desc.Height>>mip);
                const auto depth=std::max(1u,desc.Depth>>mip);
                const auto [row_bytes,rows]=block_rows(width,height,block);
                const auto slice_bytes=rows>1?std::uint64_t(guest[1])*(rows-1)+row_bytes:row_bytes;
                const auto bytes=depth>1?std::uint64_t(guest[2])*(depth-1)+slice_bytes:slice_bytes;
                if(!guest[0] || (rows>1 && guest[1]<row_bytes) || (depth>1 && guest[2]<slice_bytes) ||
                   bytes>input_limit-copied)
                    return U32(E_INVALIDARG);
                p.memory.check(guest[0],std::size_t(bytes),Memory::Read);
                data[mip].resize(std::size_t(bytes));
                p.memory.copy_out(guest[0],data[mip]);
                record_boundary_payload(p,{.from_guest=bytes});
                initial[mip]={data[mip].data(),guest[1],guest[2]};
                copied+=bytes;
            }
        }
        ID3D11Texture3D* texture=nullptr;
        const auto hr=device.CreateTexture3D(a[1]?&desc:nullptr,initial.empty()?nullptr:initial.data(),
                                             a[3]?&texture:nullptr);
        if(a[3])p.memory.store(a[3],wrap(Kind::texture3d11,Owner(texture)),32);
        return U32(hr);
    }

    template<class View,class Desc>
    U32 create_view(Args a,Kind kind,HRESULT (STDMETHODCALLTYPE ID3D11Device::*create)(
                    ID3D11Resource*,const Desc*,View**)) {
        auto& device=get<ID3D11Device>(a[0],Kind::device11);
        auto* resource=a[1]?static_cast<ID3D11Resource*>(resource11(a[1]).native.get()):nullptr;
        Desc desc{};
        if(a[2])read_structure(a[2],desc);
        if(a[3])p.memory.check(a[3],4,Memory::Write);
        View* view=nullptr;
        const auto hr=(device.*create)(resource,a[2]?&desc:nullptr,a[3]?&view:nullptr);
        if(a[3])p.memory.store(a[3],wrap(kind,Owner(view)),32);
        return U32(hr);
    }

    U32 set_render_targets(Args a) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        std::array<ID3D11RenderTargetView*,D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT> targets{};
        if(a[1]>targets.size())
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 render target count");
        if(a[1] && a[2]) {
            p.memory.check(a[2],a[1]*4,Memory::Read);
            for(U32 i=0;i<a[1];++i) {
                const auto token=p.memory.load(a[2]+4*i,32);
                if(token)targets[i]=&get<ID3D11RenderTargetView>(token,Kind::rtv11);
            }
        }
        auto* depth=a[3]?&get<ID3D11DepthStencilView>(a[3],Kind::dsv11):nullptr;
        context.OMSetRenderTargets(a[1],(a[1] && a[2])?targets.data():nullptr,depth);
        return 0;
    }

    Object& resource11(U32 token) {
        const auto entry=objects.find(token);
        if(entry==objects.end() || (entry->second.kind!=Kind::buffer11 &&
           entry->second.kind!=Kind::texture11 && entry->second.kind!=Kind::texture3d11))
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 transfer resource");
        return entry->second;
    }

    U32 wrap_resource11(ID3D11Resource* resource) {
        if(!resource)return 0;
        ID3D11Texture2D* tex2d=nullptr;
        if(SUCCEEDED(resource->QueryInterface(__uuidof(ID3D11Texture2D),reinterpret_cast<void**>(&tex2d))))
            return wrap(Kind::texture11,Owner(tex2d));
        ID3D11Buffer* buf=nullptr;
        if(SUCCEEDED(resource->QueryInterface(__uuidof(ID3D11Buffer),reinterpret_cast<void**>(&buf))))
            return wrap(Kind::buffer11,Owner(buf));
        ID3D11Texture3D* tex3d=nullptr;
        if(SUCCEEDED(resource->QueryInterface(__uuidof(ID3D11Texture3D),reinterpret_cast<void**>(&tex3d))))
            return wrap(Kind::texture3d11,Owner(tex3d));
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unsupported D3D11 view resource");
    }

    struct Texture2DLayout {U32 width,height;TextureBlock block;};
    struct Texture3DLayout {U32 width,height,depth;TextureBlock block;};

    Texture3DLayout texture3d_layout(ID3D11Texture3D& texture,U32 subresource) {
        D3D11_TEXTURE3D_DESC desc{};
        texture.GetDesc(&desc);
        const auto block=texture_block(desc.Format);
        if(!block.bytes)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unsupported D3D11 3D texture transfer format");
        if(!desc.MipLevels || subresource>=desc.MipLevels)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 3D texture subresource");
        return {std::max(1u,desc.Width>>subresource),std::max(1u,desc.Height>>subresource),
                std::max(1u,desc.Depth>>subresource),block};
    }

    Texture2DLayout texture2d_layout(ID3D11Texture2D& texture,U32 subresource) {
        D3D11_TEXTURE2D_DESC desc{};
        texture.GetDesc(&desc);
        const auto block=texture_block(desc.Format);
        if(!block.bytes)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unsupported D3D11 texture transfer format");
        if(!desc.MipLevels || subresource/desc.MipLevels>=desc.ArraySize)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 texture subresource");
        const auto mip=subresource%desc.MipLevels;
        return {std::max(1u,desc.Width>>mip),std::max(1u,desc.Height>>mip),block};
    }

    static std::pair<std::uint64_t,std::uint64_t> block_rows(U32 width,U32 height,TextureBlock block) {
        const auto cols=(std::uint64_t(width)+block.width-1)/block.width;
        const auto rows=(std::uint64_t(height)+block.height-1)/block.height;
        return {cols*block.bytes,rows};
    }

    U32 map_resource(Args a) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        auto& entry=resource11(a[1]);
        if(entry.mappings.contains(a[2]) || (entry.kind==Kind::buffer11 && a[2]))return U32(E_INVALIDARG);
        if(!a[5])return U32(E_INVALIDARG);
        p.memory.check(a[5],12,Memory::Write);
        auto* resource=static_cast<ID3D11Resource*>(entry.native.get());
        std::uint64_t row_bytes{},rows=1,slices=1;
        if(entry.kind==Kind::buffer11) {
            D3D11_BUFFER_DESC desc{};
            static_cast<ID3D11Buffer*>(resource)->GetDesc(&desc);
            row_bytes=desc.ByteWidth;
        } else if(entry.kind==Kind::texture3d11) {
            const auto layout=texture3d_layout(*static_cast<ID3D11Texture3D*>(resource),a[2]);
            std::tie(row_bytes,rows)=block_rows(layout.width,layout.height,layout.block);
            slices=layout.depth;
        } else {
            const auto layout=texture2d_layout(*static_cast<ID3D11Texture2D*>(resource),a[2]);
            std::tie(row_bytes,rows)=block_rows(layout.width,layout.height,layout.block);
        }
        D3D11_MAPPED_SUBRESOURCE mapping{};
        const auto hr=context.Map(resource,a[2],D3D11_MAP(a[3]),a[4],&mapping);
        if(FAILED(hr))return U32(hr);
        U32 alias{};
        std::uint8_t pool_bucket=0xffu;
        std::size_t mapped_bytes=0;
        bool write_back=false;
        try {
            const auto slice_bytes=rows>1?std::uint64_t(mapping.RowPitch)*(rows-1)+row_bytes:row_bytes;
            const auto bytes=slices>1?std::uint64_t(mapping.DepthPitch)*(slices-1)+slice_bytes:slice_bytes;
            if(mapping.pData && bytes>0 && (rows<=1 || mapping.RowPitch>=row_bytes) &&
               (slices<=1 || mapping.DepthPitch>=slice_bytes) && bytes<=512ull*1024*1024) {
                mapped_bytes=std::size_t(bytes);
                if(p.options.play_mode && p.memory.has_flat_arena()) {
                    if(const auto b=transfer_bucket_for(mapped_bytes)) {
                        alias=acquire_transfer_window(*b);
                        if(alias) {
                            pool_bucket=*b;
                            write_back=(a[3]!=D3D11_MAP_READ);
                            if(a[3]!=D3D11_MAP_WRITE_DISCARD) {
                                const auto arena=p.memory.pin_flat_arena();
                                if(arena.data() && p.memory.flat_range_writable(alias,U32(mapped_bytes)))
                                    std::memcpy(arena.data()+alias,mapping.pData,mapped_bytes);
                                else
                                    p.memory.copy_in(alias,std::span(static_cast<const std::uint8_t*>(mapping.pData),mapped_bytes));
                                record_boundary_payload(p,{.to_guest=mapped_bytes});
                            }
                        }
                    }
                }
                if(!alias) {
                    alias=p.map_external_bytes({static_cast<std::uint8_t*>(mapping.pData),mapped_bytes});
                    if(alias && a[3]==D3D11_MAP_READ)p.memory.protect(alias,mapped_bytes,Memory::Read);
                }
            }
            if(!alias) {
                context.Unmap(resource,a[2]);
                return U32(E_OUTOFMEMORY);
            }
            p.memory.store(a[5],alias,32);
            p.memory.store(a[5]+4,mapping.RowPitch,32);
            p.memory.store(a[5]+8,mapping.DepthPitch,32);
        } catch(...) {
            if(alias) {
                if(pool_bucket!=0xffu)release_transfer_window(pool_bucket,alias);
                else p.memory.release(alias);
            }
            context.Unmap(resource,a[2]);
            throw;
        }
        context.AddRef();
        entry.mappings.emplace(a[2],SubresourceMap{alias,Owner{&context},mapping.pData,mapped_bytes,pool_bucket,write_back});
        return U32(hr);
    }

    void unmap_subresource(Object& entry,U32 subresource) {
        const auto it=entry.mappings.find(subresource);
        if(it==entry.mappings.end())return;
        auto& m=it->second;
        if(m.pool_bucket!=0xffu) {
            if(m.write_back && m.native_data && m.bytes) {
                const auto arena=p.memory.pin_flat_arena();
                if(arena.data() && p.memory.flat_range_readable(m.buffer,U32(m.bytes)))
                    std::memcpy(m.native_data,arena.data()+m.buffer,m.bytes);
                else
                    p.memory.copy_out(m.buffer,std::span(static_cast<std::uint8_t*>(m.native_data),m.bytes));
                record_boundary_payload(p,{.from_guest=m.bytes});
            }
            release_transfer_window(m.pool_bucket,m.buffer);
        } else {
            p.memory.release(m.buffer);
        }
        auto* context=static_cast<ID3D11DeviceContext*>(m.context.get());
        context->Unmap(static_cast<ID3D11Resource*>(entry.native.get()),subresource);
        entry.mappings.erase(it);
    }

    U32 update_subresource(Args a) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        auto& entry=resource11(a[1]);
        auto* resource=static_cast<ID3D11Resource*>(entry.native.get());
        D3D11_BOX box{};
        std::uint64_t bytes{};
        if(entry.kind==Kind::buffer11) {
            if(a[2])throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer subresource");
            D3D11_BUFFER_DESC desc{};
            static_cast<ID3D11Buffer*>(resource)->GetDesc(&desc);
            bytes=desc.ByteWidth;
            if(a[3]) {
                read_structure(a[3],box);
                if(box.right>desc.ByteWidth || box.left>box.right ||
                   box.top || box.bottom!=1 || box.front || box.back!=1)
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer upload box");
                bytes=box.right-box.left;
                if(!bytes)return 0;
            }
            if(!a[4])throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer upload source");
            if(bytes>input_limit)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3D11 buffer upload exceeds input limit");
        } else if(entry.kind==Kind::texture3d11) {
            auto& texture=*static_cast<ID3D11Texture3D*>(resource);
            const auto layout=texture3d_layout(texture,a[2]);
            U32 width=layout.width,height=layout.height,depth=layout.depth;
            if(a[3]) {
                read_structure(a[3],box);
                const auto max_width=U32(((std::uint64_t(width)+layout.block.width-1)/layout.block.width)*layout.block.width);
                const auto max_height=U32(((std::uint64_t(height)+layout.block.height-1)/layout.block.height)*layout.block.height);
                if(box.right>max_width || box.bottom>max_height || box.back>depth ||
                   box.left>box.right || box.top>box.bottom || box.front>box.back)
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 3D texture upload box");
                width=box.right-box.left;
                height=box.bottom-box.top;
                depth=box.back-box.front;
                if(!width || !height || !depth)return 0;
            }
            const auto [row_bytes,rows]=block_rows(width,height,layout.block);
            const auto slice_bytes=rows>1?std::uint64_t(a[5])*(rows-1)+row_bytes:row_bytes;
            if(!a[4] || (rows>1 && a[5]<row_bytes) || (depth>1 && a[6]<slice_bytes))
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 3D texture upload source");
            bytes=depth>1?std::uint64_t(a[6])*(depth-1)+slice_bytes:slice_bytes;
            if(bytes>input_limit)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3D11 3D texture upload exceeds input limit");
        } else {
            auto& texture=*static_cast<ID3D11Texture2D*>(resource);
            const auto layout=texture2d_layout(texture,a[2]);
            U32 width=layout.width,height=layout.height;
            if(a[3]) {
                read_structure(a[3],box);
                const auto max_width=U32(((std::uint64_t(width)+layout.block.width-1)/layout.block.width)*layout.block.width);
                const auto max_height=U32(((std::uint64_t(height)+layout.block.height-1)/layout.block.height)*layout.block.height);
                if(box.right>max_width || box.bottom>max_height || box.front || box.back!=1 ||
                   box.left>box.right || box.top>box.bottom)
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 texture upload box");
                if((layout.block.width>1 && ((box.left%layout.block.width) || (box.right!=width && (box.right%layout.block.width)))) ||
                   (layout.block.height>1 && ((box.top%layout.block.height) || (box.bottom!=height && (box.bottom%layout.block.height)))))
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unaligned D3D11 block-compressed upload box");
                width=box.right-box.left;
                height=box.bottom-box.top;
                if(!width || !height)return 0;
            }
            const auto [row_bytes,rows]=block_rows(width,height,layout.block);
            if(!a[4] || (rows>1 && a[5]<row_bytes))
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 texture upload source");
            bytes=rows>1?std::uint64_t(a[5])*(rows-1)+row_bytes:row_bytes;
            if(bytes>input_limit)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3D11 texture upload exceeds input limit");
        }
        p.memory.check(a[4],std::size_t(bytes),Memory::Read);
        std::vector<std::uint8_t> source(static_cast<std::size_t>(bytes));
        p.memory.copy_out(a[4],source);
        record_boundary_payload(p,{.from_guest=source.size()});
        context.UpdateSubresource(resource,a[2],a[3]?&box:nullptr,source.data(),a[5],a[6]);
        return 0;
    }

    template<class T,std::size_t N>
    U32 set_rasterizer(Args a,void (STDMETHODCALLTYPE ID3D11DeviceContext::*set)(UINT,const T*)) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        if(a[1]>N)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 rasterizer array count");
        std::array<T,N> values{};
        if(a[1])p.memory.copy_out(a[2],{reinterpret_cast<std::uint8_t*>(values.data()),a[1]*sizeof(T)});
        (context.*set)(a[1],a[1]?values.data():nullptr);
        return 0;
    }

    template<class T,std::size_t N>
    U32 bind_slots(Args a,Kind kind,void (STDMETHODCALLTYPE ID3D11DeviceContext::*set)(UINT,UINT,T* const*)) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        if(a[1]>N || a[2]>N-a[1])
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 binding slot range");
        std::array<T*,N> values{};
        if(a[2] && a[3])p.memory.check(a[3],a[2]*4,Memory::Read);
        for(U32 i=0;a[3] && i<a[2];++i) {
            const auto token=p.memory.load(a[3]+4*i,32);
            if(token)values[i]=&get<T>(token,kind);
        }
        (context.*set)(a[1],a[2],a[2]?values.data():nullptr);
        return 0;
    }

    template<class Shader>
    U32 set_shader(Args a,Kind kind,void (STDMETHODCALLTYPE ID3D11DeviceContext::*set)(
                   Shader*,ID3D11ClassInstance* const*,UINT)) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        if(a[3])throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3D11 shader class instances are unsupported");
        (context.*set)(get_optional<Shader>(a[1],kind),nullptr,0);
        return 0;
    }

    U32 set_vertex_buffers(Args a) {
        constexpr U32 capacity=D3D11_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT;
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        const auto start=a[1],buffer_count=a[2];
        if(start>capacity || buffer_count>capacity-start)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 vertex buffer slot range");
        std::array<ID3D11Buffer*,capacity> buffers{};
        std::array<UINT,capacity> strides{},offsets{};
        if(buffer_count && a[3])p.memory.check(a[3],buffer_count*4,Memory::Read);
        if(buffer_count && a[4])p.memory.check(a[4],buffer_count*4,Memory::Read);
        if(buffer_count && a[5])p.memory.check(a[5],buffer_count*4,Memory::Read);
        for(U32 i=0;i<buffer_count;++i) {
            if(a[3])buffers[i]=get_optional<ID3D11Buffer>(p.memory.load(a[3]+4*i,32),Kind::buffer11);
            if(a[4])strides[i]=p.memory.load(a[4]+4*i,32);
            if(a[5])offsets[i]=p.memory.load(a[5]+4*i,32);
        }
        context.IASetVertexBuffers(start,buffer_count,a[3]?buffers.data():nullptr,
                                  a[4]?strides.data():nullptr,a[5]?offsets.data():nullptr);
        return 0;
    }

    U32 query_data(Args a) {
        auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
        auto& query=get<ID3D11Query>(a[1],Kind::query11);
        if(!a[2])return U32(context.GetData(&query,nullptr,a[3],a[4]));
        if(a[3]<query.GetDataSize())return U32(E_INVALIDARG);
        p.memory.check(a[2],a[3],Memory::Write);
        std::vector<std::uint8_t> data(a[3]);
        const auto hr=context.GetData(&query,data.data(),a[3],a[4]);
        if(hr==S_OK)p.memory.copy_in(a[2],data);
        return U32(hr);
    }

public:
    explicit Direct3D11(Process& process):p(process){}

    U32 wrap_texture11(ID3D11Texture2D& texture) override {
        texture.AddRef();
        return wrap(Kind::texture11,Owner(&texture));
    }

    ID3D11Device* native_device(U32 token) override {
        const auto it=objects.find(token);
        return it!=objects.end() && it->second.kind==Kind::device11?
            static_cast<ID3D11Device*>(it->second.native.get()):nullptr;
    }

    ID3D11DeviceContext* native_context(U32 token) override {
        const auto it=objects.find(token);
        return it!=objects.end() && it->second.kind==Kind::context11?
            static_cast<ID3D11DeviceContext*>(it->second.native.get()):nullptr;
    }

    ID3D11Texture2D* native_texture11(U32 token) override {
        const auto it=objects.find(token);
        return it!=objects.end() && it->second.kind==Kind::texture11?
            static_cast<ID3D11Texture2D*>(it->second.native.get()):nullptr;
    }

    void install(const std::shared_ptr<Direct3D11>& self,DxgiAdapterLookup lookup) {
        find_adapter=std::move(lookup);
        const auto api=[&](const char* dll,std::string name,unsigned argc,auto body) {
            p.register_api(dll,name,argc,[self,argc,body](Process& q) {
                std::array<U32,10> data{};
                for(unsigned i=0;i<argc;++i)data[i]=q.argument(i);
                return body(std::span(data).first(argc));
            });
            return p.resolve(dll,name);
        };
        const auto unsupported=api(d3d11_dll,"UnsupportedD3D11Method",0,[this](Args)->U32{
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unimplemented Direct3D 11 method");
        });
        const auto build=[&](Kind kind,const char* name,std::size_t size,auto setup) {
            std::vector<U32> slots(size,unsupported);
            const auto target=[&](std::size_t index,const char* symbol,unsigned argc,auto body) {
                slots.at(index)=api(d3d11_dll,std::string(name)+"::"+symbol,argc,body);
            };
            target(0,"QueryInterface",3,[this,kind](Args a){return query(kind,a);});
            target(1,"AddRef",1,[this,kind](Args a){return ++object(a[0],kind).refs;});
            target(2,"Release",1,[this,kind](Args a){return release(a[0],kind);});
            setup(target);
            const auto table=p.allocate_bytes(slots.size()*4);
            for(std::size_t i=0;i<slots.size();++i)p.memory.store(table+U32(4*i),slots[i],32);
            p.memory.protect(table,4096,Memory::Read);
            tables[std::size_t(kind)]=table;
        };
        build(Kind::device11,"ID3D11Device",43,[&](auto add) {
            add(3,"CreateBuffer",4,[this](Args a){return create_buffer(a);});
            add(5,"CreateTexture2D",4,[this](Args a){return create_texture2d(a);});
            add(6,"CreateTexture3D",4,[this](Args a){return create_texture3d(a);});
            add(7,"CreateShaderResourceView",4,[this](Args a){
                return create_view(a,Kind::srv11,&ID3D11Device::CreateShaderResourceView);
            });
            add(9,"CreateRenderTargetView",4,[this](Args a){
                return create_view(a,Kind::rtv11,&ID3D11Device::CreateRenderTargetView);
            });
            add(10,"CreateDepthStencilView",4,[this](Args a){
                return create_view(a,Kind::dsv11,&ID3D11Device::CreateDepthStencilView);
            });
            add(11,"CreateInputLayout",6,[this](Args a){return create_input_layout(a);});
            add(12,"CreateVertexShader",5,[this](Args a){
                return create_shader(a,Kind::vertex11,&ID3D11Device::CreateVertexShader);
            });
            add(13,"CreateGeometryShader",5,[this](Args a){
                return create_shader(a,Kind::geometry11,&ID3D11Device::CreateGeometryShader);
            });
            add(15,"CreatePixelShader",5,[this](Args a){
                return create_shader(a,Kind::pixel11,&ID3D11Device::CreatePixelShader);
            });
            add(18,"CreateComputeShader",5,[this](Args a){
                return create_shader(a,Kind::compute11,&ID3D11Device::CreateComputeShader);
            });
            add(20,"CreateBlendState",3,[this](Args a){
                return create_device_object(a,Kind::blend11,&ID3D11Device::CreateBlendState);
            });
            add(21,"CreateDepthStencilState",3,[this](Args a){
                return create_device_object(a,Kind::depth11,&ID3D11Device::CreateDepthStencilState);
            });
            add(22,"CreateRasterizerState",3,[this](Args a){
                return create_device_object(a,Kind::raster11,&ID3D11Device::CreateRasterizerState);
            });
            add(23,"CreateSamplerState",3,[this](Args a){
                return create_device_object(a,Kind::sampler11,&ID3D11Device::CreateSamplerState);
            });
            add(24,"CreateQuery",3,[this](Args a){
                return create_device_object(a,Kind::query11,&ID3D11Device::CreateQuery);
            });
            add(29,"CheckFormatSupport",3,[this](Args a){
                if(!a[2])return U32(E_INVALIDARG);
                p.memory.check(a[2],4,Memory::Write);
                UINT support=0;
                const auto status=get<ID3D11Device>(a[0],Kind::device11).CheckFormatSupport(DXGI_FORMAT(a[1]),&support);
                p.memory.store(a[2],support,32);
                return U32(status);
            });
            add(30,"CheckMultisampleQualityLevels",4,[this](Args a){
                if(!a[3])return U32(E_INVALIDARG);
                p.memory.check(a[3],4,Memory::Write);
                UINT quality=p.memory.load(a[3],32);
                const auto status=get<ID3D11Device>(a[0],Kind::device11).CheckMultisampleQualityLevels(
                    DXGI_FORMAT(a[1]),a[2],&quality);
                p.memory.store(a[3],quality,32);
                return U32(status);
            });
            add(33,"CheckFeatureSupport",4,[this](Args a){
                const auto query=[&]<class Data>(D3D11_FEATURE feature,bool has_input=false) {
                    Data data{};
                    if(!a[2] || a[3]!=sizeof(data))return U32(E_INVALIDARG);
                    if(has_input)read_structure(a[2],data);
                    p.memory.check(a[2],sizeof(data),Memory::Write);
                    const auto hr=get<ID3D11Device>(a[0],Kind::device11).CheckFeatureSupport(feature,&data,sizeof(data));
                    if(SUCCEEDED(hr))structure(a[2],data);
                    return U32(hr);
                };
                switch(a[1]) {
                case D3D11_FEATURE_THREADING:return query.template operator()<D3D11_FEATURE_DATA_THREADING>(D3D11_FEATURE_THREADING);
                case D3D11_FEATURE_DOUBLES:return query.template operator()<D3D11_FEATURE_DATA_DOUBLES>(D3D11_FEATURE_DOUBLES);
                case D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS:return query.template operator()<D3D11_FEATURE_DATA_D3D10_X_HARDWARE_OPTIONS>(D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS);
                case D3D11_FEATURE_FORMAT_SUPPORT:return query.template operator()<D3D11_FEATURE_DATA_FORMAT_SUPPORT>(D3D11_FEATURE_FORMAT_SUPPORT,true);
                case D3D11_FEATURE_FORMAT_SUPPORT2:return query.template operator()<D3D11_FEATURE_DATA_FORMAT_SUPPORT2>(D3D11_FEATURE_FORMAT_SUPPORT2,true);
                default:throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unimplemented D3D11 feature query");
                }
            });
            add(34,"GetPrivateData",4,[this](Args a){
                if(!a[1] || !a[2])return U32(E_INVALIDARG);
                GUID guid{};read_structure(a[1],guid);
                p.memory.check(a[2],4,Memory::Write);
                UINT size=p.memory.load(a[2],32);
                auto& dev=get<ID3D11Device>(a[0],Kind::device11);
                if(!a[3]) {
                    const auto hr=dev.GetPrivateData(guid,&size,nullptr);
                    p.memory.store(a[2],size,32);
                    return U32(hr);
                }
                if(size>input_limit)return U32(E_INVALIDARG);
                if(size)p.memory.check(a[3],size,Memory::Write);
                std::vector<std::uint8_t> data(size);
                const auto hr=dev.GetPrivateData(guid,&size,size?data.data():nullptr);
                p.memory.store(a[2],size,32);
                if(SUCCEEDED(hr) && size)p.memory.copy_in(a[3],std::span(data.data(),size));
                return U32(hr);
            });
            add(35,"SetPrivateData",4,[this](Args a){
                if(!a[1] || a[2]>input_limit || (a[2] && !a[3]))return U32(E_INVALIDARG);
                GUID guid{};read_structure(a[1],guid);
                std::vector<std::uint8_t> data(a[2]);
                if(a[2]){p.memory.check(a[3],a[2],Memory::Read);p.memory.copy_out(a[3],data);}
                return U32(get<ID3D11Device>(a[0],Kind::device11).SetPrivateData(guid,a[2],a[2]?data.data():nullptr));
            });
            add(36,"SetPrivateDataInterface",3,[this](Args a){
                if(!a[1])return U32(E_INVALIDARG);
                GUID guid{};read_structure(a[1],guid);
                if(!a[2])return U32(get<ID3D11Device>(a[0],Kind::device11).SetPrivateDataInterface(guid,nullptr));
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"non-null D3D11 SetPrivateDataInterface is unsupported");
            });
            add(37,"GetFeatureLevel",1,[this](Args a){return U32(get<ID3D11Device>(a[0],Kind::device11).GetFeatureLevel());});
            add(38,"GetCreationFlags",1,[this](Args a){return get<ID3D11Device>(a[0],Kind::device11).GetCreationFlags();});
            add(39,"GetDeviceRemovedReason",1,[this](Args a){return U32(get<ID3D11Device>(a[0],Kind::device11).GetDeviceRemovedReason());});
            add(40,"GetImmediateContext",2,[this](Args a){
                p.memory.check(a[1],4,Memory::Write);
                ID3D11DeviceContext* context=nullptr;
                get<ID3D11Device>(a[0],Kind::device11).GetImmediateContext(&context);
                p.memory.store(a[1],wrap(Kind::context11,Owner(context)),32);
                return 0u;
            });
        });
        build(Kind::context11,"ID3D11DeviceContext",115,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device(get<ID3D11DeviceContext>(a[0],Kind::context11),a[1]);});
            add(7,"VSSetConstantBuffers",4,[this](Args a){
                return bind_slots<ID3D11Buffer,D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT>(
                    a,Kind::buffer11,&ID3D11DeviceContext::VSSetConstantBuffers);
            });
            add(8,"PSSetShaderResources",4,[this](Args a){
                return bind_slots<ID3D11ShaderResourceView,D3D11_COMMONSHADER_INPUT_RESOURCE_SLOT_COUNT>(
                    a,Kind::srv11,&ID3D11DeviceContext::PSSetShaderResources);
            });
            add(9,"PSSetShader",4,[this](Args a){
                return set_shader(a,Kind::pixel11,&ID3D11DeviceContext::PSSetShader);
            });
            add(10,"PSSetSamplers",4,[this](Args a){
                return bind_slots<ID3D11SamplerState,D3D11_COMMONSHADER_SAMPLER_SLOT_COUNT>(
                    a,Kind::sampler11,&ID3D11DeviceContext::PSSetSamplers);
            });
            add(11,"VSSetShader",4,[this](Args a){
                return set_shader(a,Kind::vertex11,&ID3D11DeviceContext::VSSetShader);
            });
            add(12,"DrawIndexed",4,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).DrawIndexed(a[1],a[2],std::int32_t(a[3]));
                return 0u;
            });
            add(13,"Draw",3,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).Draw(a[1],a[2]);
                return 0u;
            });
            add(14,"Map",6,[this](Args a){return map_resource(a);});
            add(15,"Unmap",3,[this](Args a){
                auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
                auto& entry=resource11(a[1]);
                const auto it=entry.mappings.find(a[2]);
                if(it==entry.mappings.end())return 0u;
                if(it->second.context.get()!=&context)
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 resource unmap");
                unmap_subresource(entry,a[2]);
                return 0u;
            });
            add(16,"PSSetConstantBuffers",4,[this](Args a){
                return bind_slots<ID3D11Buffer,D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT>(
                    a,Kind::buffer11,&ID3D11DeviceContext::PSSetConstantBuffers);
            });
            add(17,"IASetInputLayout",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).IASetInputLayout(get_optional<ID3D11InputLayout>(a[1],Kind::input11));
                return 0u;
            });
            add(18,"IASetVertexBuffers",6,[this](Args a){return set_vertex_buffers(a);});
            add(19,"IASetIndexBuffer",4,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).IASetIndexBuffer(
                    get_optional<ID3D11Buffer>(a[1],Kind::buffer11),DXGI_FORMAT(a[2]),a[3]);
                return 0u;
            });
            add(20,"DrawIndexedInstanced",6,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).DrawIndexedInstanced(
                    a[1],a[2],a[3],std::int32_t(a[4]),a[5]);
                return 0u;
            });
            add(21,"DrawInstanced",5,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).DrawInstanced(a[1],a[2],a[3],a[4]);
                return 0u;
            });
            add(22,"GSSetConstantBuffers",4,[this](Args a){
                return bind_slots<ID3D11Buffer,D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT>(
                    a,Kind::buffer11,&ID3D11DeviceContext::GSSetConstantBuffers);
            });
            add(23,"GSSetShader",4,[this](Args a){
                return set_shader(a,Kind::geometry11,&ID3D11DeviceContext::GSSetShader);
            });
            add(24,"IASetPrimitiveTopology",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY(a[1]));
                return 0u;
            });
            add(25,"VSSetShaderResources",4,[this](Args a){
                return bind_slots<ID3D11ShaderResourceView,D3D11_COMMONSHADER_INPUT_RESOURCE_SLOT_COUNT>(
                    a,Kind::srv11,&ID3D11DeviceContext::VSSetShaderResources);
            });
            add(26,"VSSetSamplers",4,[this](Args a){
                return bind_slots<ID3D11SamplerState,D3D11_COMMONSHADER_SAMPLER_SLOT_COUNT>(
                    a,Kind::sampler11,&ID3D11DeviceContext::VSSetSamplers);
            });
            add(27,"Begin",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).Begin(&get<ID3D11Query>(a[1],Kind::query11));
                return 0u;
            });
            add(28,"End",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).End(&get<ID3D11Query>(a[1],Kind::query11));
                return 0u;
            });
            add(29,"GetData",5,[this](Args a){return query_data(a);});
            add(31,"GSSetShaderResources",4,[this](Args a){
                return bind_slots<ID3D11ShaderResourceView,D3D11_COMMONSHADER_INPUT_RESOURCE_SLOT_COUNT>(
                    a,Kind::srv11,&ID3D11DeviceContext::GSSetShaderResources);
            });
            add(32,"GSSetSamplers",4,[this](Args a){
                return bind_slots<ID3D11SamplerState,D3D11_COMMONSHADER_SAMPLER_SLOT_COUNT>(
                    a,Kind::sampler11,&ID3D11DeviceContext::GSSetSamplers);
            });
            add(33,"OMSetRenderTargets",4,[this](Args a){return set_render_targets(a);});
            add(35,"OMSetBlendState",4,[this](Args a){
                std::array<float,4> factors{};
                if(a[2])read_structure(a[2],factors);
                get<ID3D11DeviceContext>(a[0],Kind::context11).OMSetBlendState(
                    get_optional<ID3D11BlendState>(a[1],Kind::blend11),a[2]?factors.data():nullptr,a[3]);
                return 0u;
            });
            add(36,"OMSetDepthStencilState",3,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).OMSetDepthStencilState(
                    get_optional<ID3D11DepthStencilState>(a[1],Kind::depth11),a[2]);
                return 0u;
            });
            add(43,"RSSetState",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).RSSetState(
                    get_optional<ID3D11RasterizerState>(a[1],Kind::raster11));
                return 0u;
            });
            add(44,"RSSetViewports",3,[this](Args a){
                return set_rasterizer<D3D11_VIEWPORT,D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE>(
                    a,&ID3D11DeviceContext::RSSetViewports);
            });
            add(45,"RSSetScissorRects",3,[this](Args a){
                return set_rasterizer<D3D11_RECT,D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE>(
                    a,&ID3D11DeviceContext::RSSetScissorRects);
            });
            add(46,"CopySubresourceRegion",9,[this](Args a){
                auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
                auto* dest=static_cast<ID3D11Resource*>(resource11(a[1]).native.get());
                auto* source=static_cast<ID3D11Resource*>(resource11(a[6]).native.get());
                D3D11_BOX box{};
                if(a[8])read_structure(a[8],box);
                context.CopySubresourceRegion(dest,a[2],a[3],a[4],a[5],source,a[7],a[8]?&box:nullptr);
                return 0u;
            });
            add(47,"CopyResource",3,[this](Args a){
                auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
                auto* dest=static_cast<ID3D11Resource*>(resource11(a[1]).native.get());
                auto* source=static_cast<ID3D11Resource*>(resource11(a[2]).native.get());
                context.CopyResource(dest,source);
                return 0u;
            });
            add(48,"UpdateSubresource",7,[this](Args a){return update_subresource(a);});
            add(50,"ClearRenderTargetView",3,[this](Args a){
                std::array<float,4> color{};
                read_structure(a[2],color);
                get<ID3D11DeviceContext>(a[0],Kind::context11).ClearRenderTargetView(
                    &get<ID3D11RenderTargetView>(a[1],Kind::rtv11),color.data());
                return 0u;
            });
            add(53,"ClearDepthStencilView",5,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).ClearDepthStencilView(
                    &get<ID3D11DepthStencilView>(a[1],Kind::dsv11),a[2],std::bit_cast<float>(a[3]),UINT8(a[4]));
                return 0u;
            });
            add(54,"GenerateMips",2,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).GenerateMips(
                    &get<ID3D11ShaderResourceView>(a[1],Kind::srv11));
                return 0u;
            });
            add(55,"SetResourceMinLOD",3,[this](Args a){
                auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
                auto* resource=static_cast<ID3D11Resource*>(resource11(a[1]).native.get());
                context.SetResourceMinLOD(resource,std::bit_cast<float>(a[2]));
                return 0u;
            });
            add(57,"ResolveSubresource",6,[this](Args a){
                auto& context=get<ID3D11DeviceContext>(a[0],Kind::context11);
                auto* dest=static_cast<ID3D11Resource*>(resource11(a[1]).native.get());
                auto* source=static_cast<ID3D11Resource*>(resource11(a[3]).native.get());
                context.ResolveSubresource(dest,a[2],source,a[4],DXGI_FORMAT(a[5]));
                return 0u;
            });
            add(67,"CSSetShaderResources",4,[this](Args a){
                return bind_slots<ID3D11ShaderResourceView,D3D11_COMMONSHADER_INPUT_RESOURCE_SLOT_COUNT>(
                    a,Kind::srv11,&ID3D11DeviceContext::CSSetShaderResources);
            });
            add(69,"CSSetShader",4,[this](Args a){
                return set_shader(a,Kind::compute11,&ID3D11DeviceContext::CSSetShader);
            });
            add(70,"CSSetSamplers",4,[this](Args a){
                return bind_slots<ID3D11SamplerState,D3D11_COMMONSHADER_SAMPLER_SLOT_COUNT>(
                    a,Kind::sampler11,&ID3D11DeviceContext::CSSetSamplers);
            });
            add(71,"CSSetConstantBuffers",4,[this](Args a){
                return bind_slots<ID3D11Buffer,D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT>(
                    a,Kind::buffer11,&ID3D11DeviceContext::CSSetConstantBuffers);
            });
            add(78,"IAGetInputLayout",2,[this](Args a){
                if(!a[1])return 0u;
                p.memory.check(a[1],4,Memory::Write);
                ID3D11InputLayout* layout=nullptr;
                get<ID3D11DeviceContext>(a[0],Kind::context11).IAGetInputLayout(&layout);
                p.memory.store(a[1],layout?wrap(Kind::input11,Owner(layout)):0u,32);
                return 0u;
            });
            add(79,"IAGetVertexBuffers",6,[this](Args a){
                constexpr U32 cap=D3D11_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT;
                if(a[1]>cap || a[2]>cap-a[1])return 0u;
                if(a[2] && a[3])p.memory.check(a[3],a[2]*4,Memory::Write);
                if(a[2] && a[4])p.memory.check(a[4],a[2]*4,Memory::Write);
                if(a[2] && a[5])p.memory.check(a[5],a[2]*4,Memory::Write);
                std::array<ID3D11Buffer*,cap> raw{};
                std::array<UINT,cap> strides{},offsets{};
                get<ID3D11DeviceContext>(a[0],Kind::context11).IAGetVertexBuffers(
                    a[1],a[2],a[3]?raw.data():nullptr,a[4]?strides.data():nullptr,a[5]?offsets.data():nullptr);
                std::array<Owner,cap> owners{};
                for(U32 i=0;i<a[2];++i)owners[i].reset(raw[i]);
                for(U32 i=0;i<a[2];++i) {
                    if(a[3])p.memory.store(a[3]+4*i,owners[i]?wrap(Kind::buffer11,std::move(owners[i])):0u,32);
                    if(a[4])p.memory.store(a[4]+4*i,strides[i],32);
                    if(a[5])p.memory.store(a[5]+4*i,offsets[i],32);
                }
                return 0u;
            });
            add(80,"IAGetIndexBuffer",4,[this](Args a){
                if(a[1])p.memory.check(a[1],4,Memory::Write);
                if(a[2])p.memory.check(a[2],4,Memory::Write);
                if(a[3])p.memory.check(a[3],4,Memory::Write);
                ID3D11Buffer* buf=nullptr;DXGI_FORMAT fmt{};UINT off{};
                get<ID3D11DeviceContext>(a[0],Kind::context11).IAGetIndexBuffer(
                    a[1]?&buf:nullptr,a[2]?&fmt:nullptr,a[3]?&off:nullptr);
                Owner owner(buf);
                if(a[1])p.memory.store(a[1],owner?wrap(Kind::buffer11,std::move(owner)):0u,32);
                if(a[2])p.memory.store(a[2],U32(fmt),32);
                if(a[3])p.memory.store(a[3],off,32);
                return 0u;
            });
            add(83,"IAGetPrimitiveTopology",2,[this](Args a){
                if(!a[1])return 0u;
                p.memory.check(a[1],4,Memory::Write);
                D3D11_PRIMITIVE_TOPOLOGY topo{};
                get<ID3D11DeviceContext>(a[0],Kind::context11).IAGetPrimitiveTopology(&topo);
                p.memory.store(a[1],U32(topo),32);
                return 0u;
            });
            add(89,"OMGetRenderTargets",4,[this](Args a){
                constexpr U32 cap=D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT;
                if(a[1]>cap)return 0u;
                if(a[1] && a[2])p.memory.check(a[2],a[1]*4,Memory::Write);
                if(a[3])p.memory.check(a[3],4,Memory::Write);
                std::array<ID3D11RenderTargetView*,cap> raw{};
                ID3D11DepthStencilView* dsv=nullptr;
                get<ID3D11DeviceContext>(a[0],Kind::context11).OMGetRenderTargets(
                    a[1],(a[1] && a[2])?raw.data():nullptr,a[3]?&dsv:nullptr);
                std::array<Owner,cap> owners{};
                for(U32 i=0;i<a[1];++i)owners[i].reset(raw[i]);
                Owner dsv_owner(dsv);
                if(a[1] && a[2])for(U32 i=0;i<a[1];++i)p.memory.store(a[2]+4*i,owners[i]?wrap(Kind::rtv11,std::move(owners[i])):0u,32);
                if(a[3])p.memory.store(a[3],dsv_owner?wrap(Kind::dsv11,std::move(dsv_owner)):0u,32);
                return 0u;
            });
            add(91,"OMGetBlendState",4,[this](Args a){
                if(a[1])p.memory.check(a[1],4,Memory::Write);
                if(a[2])p.memory.check(a[2],16,Memory::Write);
                if(a[3])p.memory.check(a[3],4,Memory::Write);
                ID3D11BlendState* state=nullptr;std::array<float,4> factor{};UINT mask{};
                get<ID3D11DeviceContext>(a[0],Kind::context11).OMGetBlendState(
                    a[1]?&state:nullptr,a[2]?factor.data():nullptr,a[3]?&mask:nullptr);
                Owner owner(state);
                if(a[1])p.memory.store(a[1],owner?wrap(Kind::blend11,std::move(owner)):0u,32);
                if(a[2])structure(a[2],factor);
                if(a[3])p.memory.store(a[3],mask,32);
                return 0u;
            });
            add(92,"OMGetDepthStencilState",3,[this](Args a){
                if(a[1])p.memory.check(a[1],4,Memory::Write);
                if(a[2])p.memory.check(a[2],4,Memory::Write);
                ID3D11DepthStencilState* state=nullptr;UINT ref{};
                get<ID3D11DeviceContext>(a[0],Kind::context11).OMGetDepthStencilState(
                    a[1]?&state:nullptr,a[2]?&ref:nullptr);
                Owner owner(state);
                if(a[1])p.memory.store(a[1],owner?wrap(Kind::depth11,std::move(owner)):0u,32);
                if(a[2])p.memory.store(a[2],ref,32);
                return 0u;
            });
            add(94,"RSGetState",2,[this](Args a){
                if(!a[1])return 0u;
                p.memory.check(a[1],4,Memory::Write);
                ID3D11RasterizerState* state=nullptr;
                get<ID3D11DeviceContext>(a[0],Kind::context11).RSGetState(&state);
                p.memory.store(a[1],state?wrap(Kind::raster11,Owner(state)):0u,32);
                return 0u;
            });
            add(95,"RSGetViewports",3,[this](Args a){
                if(!a[1])return 0u;
                p.memory.check(a[1],4,Memory::Write);
                UINT viewport_count=p.memory.load(a[1],32);
                auto& ctx=get<ID3D11DeviceContext>(a[0],Kind::context11);
                if(!a[2]){ctx.RSGetViewports(&viewport_count,nullptr);p.memory.store(a[1],viewport_count,32);return 0u;}
                constexpr UINT cap=D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE;
                UINT req=std::min(viewport_count,cap);
                if(req)p.memory.check(a[2],req*sizeof(D3D11_VIEWPORT),Memory::Write);
                std::array<D3D11_VIEWPORT,cap> vals{};
                ctx.RSGetViewports(&req,vals.data());
                p.memory.store(a[1],req,32);
                if(req)p.memory.copy_in(a[2],std::span(reinterpret_cast<const std::uint8_t*>(vals.data()),req*sizeof(D3D11_VIEWPORT)));
                return 0u;
            });
            add(96,"RSGetScissorRects",3,[this](Args a){
                if(!a[1])return 0u;
                p.memory.check(a[1],4,Memory::Write);
                UINT rectangle_count=p.memory.load(a[1],32);
                auto& ctx=get<ID3D11DeviceContext>(a[0],Kind::context11);
                if(!a[2]){ctx.RSGetScissorRects(&rectangle_count,nullptr);p.memory.store(a[1],rectangle_count,32);return 0u;}
                constexpr UINT cap=D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE;
                UINT req=std::min(rectangle_count,cap);
                if(req)p.memory.check(a[2],req*sizeof(D3D11_RECT),Memory::Write);
                std::array<D3D11_RECT,cap> vals{};
                ctx.RSGetScissorRects(&req,vals.data());
                p.memory.store(a[1],req,32);
                if(req)p.memory.copy_in(a[2],std::span(reinterpret_cast<const std::uint8_t*>(vals.data()),req*sizeof(D3D11_RECT)));
                return 0u;
            });
            add(110,"ClearState",1,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).ClearState();
                return 0u;
            });
            add(111,"Flush",1,[this](Args a){
                get<ID3D11DeviceContext>(a[0],Kind::context11).Flush();
                return 0u;
            });
            add(112,"GetType",1,[this](Args a){return U32(get<ID3D11DeviceContext>(a[0],Kind::context11).GetType());});
            add(113,"GetContextFlags",1,[this](Args a){return get<ID3D11DeviceContext>(a[0],Kind::context11).GetContextFlags();});
        });
        build(Kind::texture11,"ID3D11Texture2D",11,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device(get<ID3D11Texture2D>(a[0],Kind::texture11),a[1]);});
            add(7,"GetType",2,[this](Args a){
                object(a[0],Kind::texture11);
                p.memory.store(a[1],D3D11_RESOURCE_DIMENSION_TEXTURE2D,32);
                return 0u;
            });
            add(8,"SetEvictionPriority",2,[this](Args a){get<ID3D11Texture2D>(a[0],Kind::texture11).SetEvictionPriority(a[1]);return 0u;});
            add(9,"GetEvictionPriority",1,[this](Args a){return get<ID3D11Texture2D>(a[0],Kind::texture11).GetEvictionPriority();});
            add(10,"GetDesc",2,[this](Args a){
                D3D11_TEXTURE2D_DESC desc{};
                get<ID3D11Texture2D>(a[0],Kind::texture11).GetDesc(&desc);
                structure(a[1],desc);
                return 0u;
            });
        });
        build(Kind::texture3d11,"ID3D11Texture3D",11,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device(get<ID3D11Texture3D>(a[0],Kind::texture3d11),a[1]);});
            add(7,"GetType",2,[this](Args a){
                object(a[0],Kind::texture3d11);
                p.memory.store(a[1],D3D11_RESOURCE_DIMENSION_TEXTURE3D,32);
                return 0u;
            });
            add(8,"SetEvictionPriority",2,[this](Args a){get<ID3D11Texture3D>(a[0],Kind::texture3d11).SetEvictionPriority(a[1]);return 0u;});
            add(9,"GetEvictionPriority",1,[this](Args a){return get<ID3D11Texture3D>(a[0],Kind::texture3d11).GetEvictionPriority();});
            add(10,"GetDesc",2,[this](Args a){
                D3D11_TEXTURE3D_DESC desc{};
                get<ID3D11Texture3D>(a[0],Kind::texture3d11).GetDesc(&desc);
                structure(a[1],desc);
                return 0u;
            });
        });
        build(Kind::buffer11,"ID3D11Buffer",11,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device(get<ID3D11Buffer>(a[0],Kind::buffer11),a[1]);});
            add(7,"GetType",2,[this](Args a){
                D3D11_RESOURCE_DIMENSION type{};
                get<ID3D11Buffer>(a[0],Kind::buffer11).GetType(&type);
                p.memory.store(a[1],U32(type),32);
                return 0u;
            });
            add(8,"SetEvictionPriority",2,[this](Args a){
                get<ID3D11Buffer>(a[0],Kind::buffer11).SetEvictionPriority(a[1]);
                return 0u;
            });
            add(9,"GetEvictionPriority",1,[this](Args a){return get<ID3D11Buffer>(a[0],Kind::buffer11).GetEvictionPriority();});
            add(10,"GetDesc",2,[this](Args a){
                D3D11_BUFFER_DESC desc{};
                get<ID3D11Buffer>(a[0],Kind::buffer11).GetDesc(&desc);
                structure(a[1],desc);
                return 0u;
            });
        });
        const auto view=[&]<class View,class Desc>(Kind kind,const char* name) {
            build(kind,name,9,[&](auto add) {
                add(3,"GetDevice",2,[this,kind](Args a){return get_device(get<View>(a[0],kind),a[1]);});
                add(7,"GetResource",2,[this,kind](Args a){
                    p.memory.check(a[1],4,Memory::Write);
                    ID3D11Resource* resource=nullptr;
                    get<View>(a[0],kind).GetResource(&resource);
                    Owner owner(resource);
                    p.memory.store(a[1],wrap_resource11(resource),32);
                    return 0u;
                });
                add(8,"GetDesc",2,[this,kind](Args a){
                    Desc desc{};
                    get<View>(a[0],kind).GetDesc(&desc);
                    structure(a[1],desc);
                    return 0u;
                });
            });
        };
        view.operator()<ID3D11RenderTargetView,D3D11_RENDER_TARGET_VIEW_DESC>(Kind::rtv11,"ID3D11RenderTargetView");
        view.operator()<ID3D11ShaderResourceView,D3D11_SHADER_RESOURCE_VIEW_DESC>(Kind::srv11,"ID3D11ShaderResourceView");
        view.operator()<ID3D11DepthStencilView,D3D11_DEPTH_STENCIL_VIEW_DESC>(Kind::dsv11,"ID3D11DepthStencilView");
        const auto shader_child=[&]<class Child>(Kind kind,const char* name) {
            build(kind,name,7,[&](auto add) {
                add(3,"GetDevice",2,[this,kind](Args a){return get_device(get<Child>(a[0],kind),a[1]);});
            });
        };
        shader_child.operator()<ID3D11InputLayout>(Kind::input11,"ID3D11InputLayout");
        shader_child.operator()<ID3D11VertexShader>(Kind::vertex11,"ID3D11VertexShader");
        shader_child.operator()<ID3D11PixelShader>(Kind::pixel11,"ID3D11PixelShader");
        shader_child.operator()<ID3D11GeometryShader>(Kind::geometry11,"ID3D11GeometryShader");
        shader_child.operator()<ID3D11ComputeShader>(Kind::compute11,"ID3D11ComputeShader");
        const auto state=[&]<class State,class Desc>(Kind kind,const char* name) {
            build(kind,name,8,[&](auto add) {
                add(3,"GetDevice",2,[this,kind](Args a){return get_device(get<State>(a[0],kind),a[1]);});
                add(7,"GetDesc",2,[this,kind](Args a){
                    Desc desc{};
                    get<State>(a[0],kind).GetDesc(&desc);
                    structure(a[1],desc);
                    return 0u;
                });
            });
        };
        state.operator()<ID3D11SamplerState,D3D11_SAMPLER_DESC>(Kind::sampler11,"ID3D11SamplerState");
        state.operator()<ID3D11RasterizerState,D3D11_RASTERIZER_DESC>(Kind::raster11,"ID3D11RasterizerState");
        state.operator()<ID3D11BlendState,D3D11_BLEND_DESC>(Kind::blend11,"ID3D11BlendState");
        state.operator()<ID3D11DepthStencilState,D3D11_DEPTH_STENCIL_DESC>(Kind::depth11,"ID3D11DepthStencilState");
        build(Kind::query11,"ID3D11Query",9,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device(get<ID3D11Query>(a[0],Kind::query11),a[1]);});
            add(7,"GetDataSize",1,[this](Args a){return get<ID3D11Query>(a[0],Kind::query11).GetDataSize();});
            add(8,"GetDesc",2,[this](Args a){
                D3D11_QUERY_DESC desc{};
                get<ID3D11Query>(a[0],Kind::query11).GetDesc(&desc);
                structure(a[1],desc);
                return 0u;
            });
        });
        api(d3d11_dll,"D3D11CreateDevice",10,[this](Args a){return device11(a);});
    }
};

} // namespace

std::shared_ptr<D3d11Host> install_direct3d11(Process& p) {
    const auto instance=std::make_shared<Direct3D11>(p);
    auto lookup=install_dxgi(p,[weak=std::weak_ptr(instance)](U32 token)->ID3D11Device* {
        const auto owner=weak.lock();
        return owner?owner->native_device(token):nullptr;
    },[weak=std::weak_ptr(instance)](ID3D11Texture2D& texture)->U32 {
        const auto owner=weak.lock();
        if(!owner)throw std::logic_error("DXGI texture owner unavailable");
        return owner->wrap_texture11(texture);
    });
    instance->install(instance,std::move(lookup));
    return instance;
}

}
#endif
