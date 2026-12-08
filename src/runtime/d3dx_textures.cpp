#include "d3d11_host.hpp"
#include "guest_path.hpp"
#include "win2win/process.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d10_1.h>
#include <d3d11.h>

#include <array>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace wr {
namespace {
constexpr char d3dx10[]="d3dx10_42.dll", d3dx11[]="d3dx11_42.dll";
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

const Library& native_d3dx10(){static const Library value(L"d3dx10_42.dll");return value;}
const Library& native_d3dx11(){static const Library value(L"d3dx11_42.dll");return value;}

struct NativeRelease {void operator()(IUnknown* pointer)const {if(pointer)pointer->Release();}};
using Owner=std::unique_ptr<IUnknown,NativeRelease>;
using Args=std::span<const U32>;

enum class Kind {device10,texture10,blob,count};
constexpr std::size_t count=std::size_t(Kind::count);

struct ImageInfo {std::array<U32,9> values;};
struct ImageLoadInfo {std::array<U32,12> values;ImageInfo* source_info;};
static_assert(offsetof(ImageLoadInfo,source_info)==48);

using Create10=HRESULT (WINAPI*)(ID3D10Device*,const void*,SIZE_T,ImageLoadInfo*,void*,ID3D10Resource**,HRESULT*);
using Create11=HRESULT (WINAPI*)(ID3D11Device*,const void*,SIZE_T,ImageLoadInfo*,void*,ID3D11Resource**,HRESULT*);
using Save10=HRESULT (WINAPI*)(ID3D10Resource*,UINT,ID3D10Blob**,UINT);
using Save11=HRESULT (WINAPI*)(ID3D11DeviceContext*,ID3D11Resource*,UINT,ID3D10Blob**,UINT);
using File10=HRESULT (WINAPI*)(ID3D10Resource*,UINT,LPCWSTR);

class Textures {
    struct Object {
        Kind kind;
        Owner native;
        U32 refs{1},buffer{};
    };
    Process& p;
    std::shared_ptr<D3d11Host> d3d11;
    std::array<U32,count> tables{};
    std::map<U32,Object> objects;

    Object& object(U32 token,Kind kind) {
        const auto entry=objects.find(token);
        if(entry==objects.end() || entry->second.kind!=kind)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid Direct3D object");
        return entry->second;
    }

    template<class T>T& get(U32 token,Kind kind) {
        return *static_cast<T*>(object(token,kind).native.get());
    }

    U32 wrap(Kind kind,Owner native) {
        if(!native)return 0;
        for(auto& [token,existing]:objects) {
            if(existing.kind==kind && existing.native.get()==native.get()) {
                ++existing.refs;
                return token;
            }
        }
        if(objects.size()>=4096)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"Direct3D object limit exceeded");
        const auto token=p.allocate_bytes(4);
        try {
            p.memory.store(token,tables[std::size_t(kind)],32);
            p.memory.protect(token,4096,Memory::Read);
            objects.emplace(token,Object{kind,std::move(native)});
        } catch(...) {
            p.memory.release(token);
            throw;
        }
        return token;
    }

    U32 release(U32 token,Kind kind) {
        auto& entry=object(token,kind);
        const auto remaining=--entry.refs;
        if(!remaining) {
            if(entry.buffer)p.memory.release(entry.buffer);
            p.memory.release(token);
            objects.erase(token);
        }
        return remaining;
    }

    static bool matches(Kind kind,const GUID& iid) {
        if(IsEqualGUID(iid,unknown_iid))return true;
        switch(kind) {
        case Kind::device10:return IsEqualGUID(iid,__uuidof(ID3D10Device));
        case Kind::texture10:return IsEqualGUID(iid,__uuidof(ID3D10Resource)) ||
            IsEqualGUID(iid,__uuidof(ID3D10DeviceChild)) || IsEqualGUID(iid,__uuidof(ID3D10Texture2D));
        case Kind::blob:return IsEqualGUID(iid,__uuidof(ID3D10Blob));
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

    U32 get_device10(ID3D10Texture2D& child,U32 address) {
        p.memory.check(address,4,Memory::Write);
        ID3D10Device* device=nullptr;
        child.GetDevice(&device);
        p.memory.store(address,wrap(Kind::device10,Owner(device)),32);
        return 0;
    }

    U32 device10(Args a) {
        if(a[0] || a[2] || !a[5])return U32(E_INVALIDARG);
        p.memory.check(a[5],4,Memory::Write);
        static const Library api(L"d3d10.dll");
        const auto create=api.get<decltype(&::D3D10CreateDevice)>("D3D10CreateDevice");
        if(!create)return U32(E_NOINTERFACE);
        ID3D10Device* device=nullptr;
        const auto hr=create(nullptr,D3D10_DRIVER_TYPE(a[1]),nullptr,a[3],a[4],&device);
        p.memory.store(a[5],wrap(Kind::device10,Owner(device)),32);
        return U32(hr);
    }

    template<class Device,class Resource,class Texture,class WrapTexture>
    U32 create_texture_impl(Args a,Device& native,
                            HRESULT (WINAPI* create)(Device*,const void*,SIZE_T,ImageLoadInfo*,void*,Resource**,HRESULT*),
                            WrapTexture wrap_texture) {
        p.memory.check(a[5],4,Memory::Write);
        if(a[6])p.memory.check(a[6],4,Memory::Read|Memory::Write);
        std::vector<std::uint8_t> bytes(a[2]);
        p.memory.copy_out(a[1],bytes);
        ImageInfo info{};
        ImageLoadInfo load{};
        if(a[3]) {
            p.memory.check(a[3],52,Memory::Read);
            for(std::size_t i=0;i<load.values.size();++i)load.values[i]=p.memory.load(a[3]+U32(4*i),32);
            const auto info_address=p.memory.load(a[3]+48,32);
            if(info_address) {
                p.memory.copy_out(info_address,{reinterpret_cast<std::uint8_t*>(&info),sizeof(info)});
                load.source_info=&info;
            }
        }
        HRESULT result=a[6]?HRESULT(p.memory.load(a[6],32)):S_OK;
        Resource* resource=nullptr;
        const auto hr=create(&native,bytes.data(),bytes.size(),a[3]?&load:nullptr,nullptr,&resource,a[6]?&result:nullptr);
        Owner owner(resource);
        U32 token{};
        if(SUCCEEDED(hr)) {
            Texture* texture=nullptr;
            if(!resource || FAILED(resource->QueryInterface(__uuidof(Texture),reinterpret_cast<void**>(&texture))))
                return U32(E_NOINTERFACE);
            token=wrap_texture(texture);
        }
        p.memory.store(a[5],token,32);
        if(a[6])p.memory.store(a[6],U32(result),32);
        return U32(hr);
    }

    U32 create_texture10(Args a) {
        const auto create=native_d3dx10().get<Create10>("D3DX10CreateTextureFromMemory");
        if(!a[0] || !a[1] || !a[2] || a[2]>input_limit || a[4] || !a[5])return U32(E_INVALIDARG);
        if(!create)return U32(E_NOINTERFACE);
        auto& native=get<ID3D10Device>(a[0],Kind::device10);
        return create_texture_impl<ID3D10Device,ID3D10Resource,ID3D10Texture2D>(
            a,native,create,[this](ID3D10Texture2D* texture){return wrap(Kind::texture10,Owner(texture));});
    }

    U32 create_texture11(Args a) {
        const auto create=native_d3dx11().get<Create11>("D3DX11CreateTextureFromMemory");
        if(!a[0] || !a[1] || !a[2] || a[2]>input_limit || a[4] || !a[5])return U32(E_INVALIDARG);
        if(!create)return U32(E_NOINTERFACE);
        auto* native=d3d11->native_device(a[0]);
        if(!native)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid Direct3D object");
        return create_texture_impl<ID3D11Device,ID3D11Resource,ID3D11Texture2D>(
            a,*native,create,[this](ID3D11Texture2D* texture){
                Owner owner(texture);
                return d3d11->wrap_texture11(*texture);
            });
    }

    template<class Save>U32 save_blob(U32 output,Save save) {
        if(!output)return U32(E_INVALIDARG);
        p.memory.check(output,4,Memory::Write);
        ID3D10Blob* blob=nullptr;
        const auto hr=save(&blob);
        p.memory.store(output,wrap(Kind::blob,Owner(blob)),32);
        return U32(hr);
    }

    U32 save_file(Args a) {
        const auto save=native_d3dx10().get<File10>("D3DX10SaveTextureToFileW");
        if(!save)return U32(E_NOINTERFACE);
        if(!a[0] || !a[2])return U32(E_INVALIDARG);
        if(!p.options.allow_file_write)return U32(E_ACCESSDENIED);
        auto& resource=get<ID3D10Texture2D>(a[0],Kind::texture10);
        try {
            const auto path=resolve_ansi_guest_path(p,a[2]);
            return U32(save(&resource,a[1],path.c_str()));
        } catch(const GuestFault& fault) {
            if(fault.kind!=FaultKind::unsupported)throw;
            return U32(E_ACCESSDENIED);
        } catch(const std::filesystem::filesystem_error&) {
            return U32(E_ACCESSDENIED);
        }
    }

public:
    Textures(Process& process,std::shared_ptr<D3d11Host> host)
        :p(process),d3d11(std::move(host)){}

    void install(const std::shared_ptr<Textures>& self) {
        const auto api=[&](const char* dll,std::string name,unsigned argc,auto body) {
            p.register_api(dll,name,argc,[self,argc,body](Process& q) {
                std::array<U32,10> data{};
                for(unsigned i=0;i<argc;++i)data[i]=q.argument(i);
                return body(std::span(data).first(argc));
            });
            return p.resolve(dll,name);
        };
        const auto unsupported=api(d3dx10,"UnsupportedTextureMethod",0,[this](Args)->U32{
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"unimplemented Direct3D texture method");
        });
        const auto build=[&](Kind kind,const char* name,std::size_t size,auto setup) {
            std::vector<U32> slots(size,unsupported);
            const auto target=[&](std::size_t index,const char* symbol,unsigned argc,auto body) {
                slots.at(index)=api(d3dx10,std::string(name)+"::"+symbol,argc,body);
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
        build(Kind::device10,"ID3D10Device",98,[&](auto add) {
            add(63,"GetDeviceRemovedReason",1,[this](Args a){return U32(get<ID3D10Device>(a[0],Kind::device10).GetDeviceRemovedReason());});
            add(94,"GetCreationFlags",1,[this](Args a){return get<ID3D10Device>(a[0],Kind::device10).GetCreationFlags();});
        });
        build(Kind::texture10,"ID3D10Texture2D",13,[&](auto add) {
            add(3,"GetDevice",2,[this](Args a){return get_device10(get<ID3D10Texture2D>(a[0],Kind::texture10),a[1]);});
            add(7,"GetType",2,[this](Args a){
                object(a[0],Kind::texture10);
                p.memory.store(a[1],D3D11_RESOURCE_DIMENSION_TEXTURE2D,32);
                return 0u;
            });
            add(8,"SetEvictionPriority",2,[this](Args a){get<ID3D10Texture2D>(a[0],Kind::texture10).SetEvictionPriority(a[1]);return 0u;});
            add(9,"GetEvictionPriority",1,[this](Args a){return get<ID3D10Texture2D>(a[0],Kind::texture10).GetEvictionPriority();});
            add(12,"GetDesc",2,[this](Args a){
                D3D10_TEXTURE2D_DESC desc{};
                get<ID3D10Texture2D>(a[0],Kind::texture10).GetDesc(&desc);
                structure(a[1],desc);
                return 0u;
            });
        });
        build(Kind::blob,"ID3DBlob",5,[&](auto add) {
            add(3,"GetBufferPointer",1,[this](Args a){
                auto& entry=object(a[0],Kind::blob);
                auto& blob=*static_cast<ID3D10Blob*>(entry.native.get());
                const auto size=blob.GetBufferSize();
                if(size>input_limit)return 0u;
                if(!entry.buffer && size)
                    entry.buffer=p.map_external_bytes({static_cast<std::uint8_t*>(blob.GetBufferPointer()),size});
                return entry.buffer;
            });
            add(4,"GetBufferSize",1,[this](Args a){return U32(get<ID3D10Blob>(a[0],Kind::blob).GetBufferSize());});
        });
        api("d3d10.dll","D3D10CreateDevice",6,[this](Args a){return device10(a);});
        api(d3dx10,"D3DX10CreateTextureFromMemory",7,[this](Args a){return create_texture10(a);});
        api(d3dx11,"D3DX11CreateTextureFromMemory",7,[this](Args a){return create_texture11(a);});
        api(d3dx10,"D3DX10SaveTextureToMemory",4,[this](Args a) {
            const auto save=native_d3dx10().get<Save10>("D3DX10SaveTextureToMemory");
            if(!save)return U32(E_NOINTERFACE);
            auto& resource=get<ID3D10Texture2D>(a[0],Kind::texture10);
            return save_blob(a[2],[&](auto output){return save(&resource,a[1],output,a[3]);});
        });
        api(d3dx11,"D3DX11SaveTextureToMemory",5,[this](Args a) {
            const auto save=native_d3dx11().get<Save11>("D3DX11SaveTextureToMemory");
            if(!save)return U32(E_NOINTERFACE);
            auto* context=d3d11->native_context(a[0]);
            auto* resource=d3d11->native_texture11(a[1]);
            if(!context || !resource)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid Direct3D object");
            return save_blob(a[3],[&](auto output){return save(context,resource,a[2],output,a[4]);});
        });
        api(d3dx10,"D3DX10SaveTextureToFileA",3,[this](Args a){return save_file(a);});
    }
};
}
void install_d3dx_textures(Process& p) {
    auto d3d11=install_direct3d11(p);
    const auto instance=std::make_shared<Textures>(p,std::move(d3d11));
    instance->install(instance);
}
}
#else
namespace wr {void install_d3dx_textures(Process&) {}}
#endif
