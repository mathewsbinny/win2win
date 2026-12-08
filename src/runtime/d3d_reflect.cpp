#include "win2win/process.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11shader.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <span>
#include <vector>

namespace wr {
namespace {
constexpr char library[]="d3dcompiler_42.dll";
constexpr GUID legacy_iid{0x17f27486,0xa342,0x4d10,{0x88,0x42,0xab,0x08,0x74,0xe7,0xf6,0x70}};
constexpr GUID unknown_iid{0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
constexpr U32 shader_limit=16*1024*1024;
constexpr std::size_t object_limit=65536;
using Reflect=HRESULT (WINAPI*)(LPCVOID,SIZE_T,REFIID,void**);
using Args=std::span<const U32>;

struct Compiler {
    HMODULE library=::LoadLibraryExW(L"d3dcompiler_42.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    Reflect reflect=library?reinterpret_cast<Reflect>(::GetProcAddress(library,"D3DReflect")):nullptr;
    ~Compiler(){if(library)::FreeLibrary(library);}
};

const Compiler& compiler() {
    static const Compiler instance;
    return instance;
}

enum class Kind {shader,buffer,variable,type};

struct ReleaseNative {
    void operator()(ID3D11ShaderReflection* ptr) const {ptr->Release();}
};

struct Root {
    U32 token{},references{1};
    std::vector<std::uint8_t> shader;
    std::unique_ptr<ID3D11ShaderReflection,ReleaseNative> native;
    std::map<std::pair<Kind,const void*>,U32> children;
    std::map<std::pair<const void*,std::size_t>,U32> data;
    std::size_t data_bytes{};
};

struct Child {
    U32 owner;
    Kind kind;
    void* native;
};

class Reflection {
public:
    explicit Reflection(Process& process):p(process) {}
    void install(const std::shared_ptr<Reflection>& instance);

private:
    Process& p;
    std::map<U32,Root> roots;
    std::map<U32,Child> children;
    std::map<Kind,U32> tables;
    std::size_t shader_bytes{};

    [[noreturn]] void unsupported(const std::string& message) {
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3DReflect: "+message);
    }

    template<class T>
    T read(U32 address) {
        T value{};
        p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(value)));
        return value;
    }

    template<class T>
    void write(U32 address,const T& value) {
        p.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
    }

    template<class T,std::size_t Size,class NativeCall,class Marshal>
    U32 descriptor(U32 address,NativeCall call,Marshal marshal) {
        if(!address)return U32(E_INVALIDARG);
        p.memory.check(address,Size*sizeof(U32),Memory::Write);
        T value{};
        const auto hr=call(&value);
        if(SUCCEEDED(hr))write(address,marshal(value));
        return U32(hr);
    }

    U32 reflect(Args a);
    U32 query(Args a);
    U32 release(U32 token);
    U32 add_ref(Root& root);
    U32 guest_data(Root& root,const void* data,std::size_t length);
    U32 guest_string(Root& root,const char* name);
    U32 wrap(Root& root,Kind kind,void* native);
    U32 object_page(Kind kind);
    U32 shader_desc(Root& root,U32 address);
    U32 binding_desc(Root& root,U32 input,U32 output,bool by_name);
    U32 signature_desc(Root& root,U32 index,U32 address,unsigned slot);
    U32 buffer_desc(Root& root,ID3D11ShaderReflectionConstantBuffer& buffer,U32 address);
    U32 variable_desc(Root& root,ID3D11ShaderReflectionVariable& variable,U32 address);
    U32 type_desc(Root& root,ID3D11ShaderReflectionType& type,U32 address);

    void install_root(const std::shared_ptr<Reflection>& instance);
    void install_buffer(const std::shared_ptr<Reflection>& instance);
    void install_variable(const std::shared_ptr<Reflection>& instance);
    void install_type(const std::shared_ptr<Reflection>& instance);

    template<class Call>
    U32 api(const std::shared_ptr<Reflection>& instance,const std::string& name,unsigned count,Call call) {
        p.register_api(library,name,count,[instance,count,call](Process& q) {
            std::array<U32,4> args{};
            for(unsigned i=0;i<count;++i)args[i]=q.argument(i);
            return call(std::span(args).first(count));
        });
        return p.resolve(library,name);
    }

    template<class Call>
    U32 root_method(const std::shared_ptr<Reflection>& instance,const char* name,unsigned count,Call call) {
        return api(instance,std::string("ID3D11ShaderReflection::")+name,count,[this,call](Args a) {
            const auto root=roots.find(a[0]);
            if(root==roots.end())unsupported("invalid or released reflection object");
            return call(root->second,a);
        });
    }

    template<class T,class Call>
    U32 child_method(const std::shared_ptr<Reflection>& instance,Kind kind,const char* name,unsigned count,Call call) {
        return api(instance,name,count,[this,kind,call](Args a) {
            const auto item=children.find(a[0]);
            if(item==children.end() || item->second.kind!=kind)unsupported("invalid or released reflection child");
            auto& root=roots.at(item->second.owner);
            return call(root,*static_cast<T*>(item->second.native),a);
        });
    }

    template<std::size_t N>
    void table(Kind kind,const std::array<U32,N>& entries) {
        const auto address=p.allocate_bytes(sizeof(entries));
        write(address,entries);
        p.memory.protect(address,sizeof(entries),Memory::Read);
        tables.emplace(kind,address);
    }
};

U32 Reflection::reflect(Args a) {
    if(!a[3] || !a[2])return U32(E_INVALIDARG);
    p.memory.check(a[3],4,Memory::Write);
    const auto iid=read<GUID>(a[2]);
    if(a[1]>shader_limit)unsupported("shader bytecode exceeds the 16 MiB limit");
    if(a[1]>512*1024*1024-shader_bytes)unsupported("aggregate shader bytecode budget exhausted");
    const auto entry=compiler().reflect;
    if(!entry)unsupported("System32 D3DCompiler_42 is unavailable");
    Root root;
    root.shader.resize(a[0]?a[1]:0);
    if(!root.shader.empty())p.memory.copy_out(a[0],root.shader);

    int untouched{};
    void* pointer=&untouched;
    const auto hr=entry(a[0]?root.shader.data():nullptr,a[1],iid,&pointer);
    if(FAILED(hr)) {
        if(pointer!=&untouched)write(a[3],U32{0});
        return U32(hr);
    }

    if(!pointer || pointer==&untouched)return U32(E_FAIL);
    if(!IsEqualGUID(iid,legacy_iid) && !IsEqualGUID(iid,unknown_iid)) {
        static_cast<IUnknown*>(pointer)->Release();
        unsupported("native interface has no guest ABI adapter");
    }
    root.native.reset(static_cast<ID3D11ShaderReflection*>(pointer));
    if(roots.size()>=object_limit)unsupported("reflection object budget exhausted");
    const auto token=object_page(Kind::shader);
    root.token=token;
    try {roots.emplace(token,std::move(root));}
    catch(...) {p.memory.release(token);throw;}
    shader_bytes+=roots.at(token).shader.size();
    write(a[3],token);
    return U32(hr);
}

U32 Reflection::object_page(Kind kind) {
    const auto token=p.allocate_bytes(4);
    try {
        write(token,tables.at(kind));
        p.memory.protect(token,4,Memory::Read);
    } catch(...) {
        p.memory.release(token);
        throw;
    }
    return token;
}

U32 Reflection::guest_data(Root& root,const void* data,std::size_t length) {
    if(!data || !length)return 0;
    const auto key=std::pair(data,length);
    const auto found=root.data.find(key);
    if(found!=root.data.end())return found->second;
    if(root.data.size()>=object_limit || length>shader_limit-root.data_bytes)
        unsupported("reflection metadata budget exhausted");
    const auto address=p.allocate_bytes(length);
    try {
        p.memory.copy_in(address,std::span(static_cast<const std::uint8_t*>(data),length));
        p.memory.protect(address,length,Memory::Read);
        root.data.emplace(key,address);
    } catch(...) {
        p.memory.release(address);
        throw;
    }
    root.data_bytes+=length;
    return address;
}

U32 Reflection::guest_string(Root& root,const char* name) {
    if(!name)return 0;
    constexpr std::size_t limit=4096;
    const auto length=strnlen(name,limit);
    if(length==limit)unsupported("reflection metadata name exceeds 4095 bytes");
    return guest_data(root,name,length+1);
}

U32 Reflection::wrap(Root& root,Kind kind,void* native) {
    if(!native)return 0;
    const std::pair<Kind,const void*> key{kind,native};
    const auto found=root.children.find(key);
    if(found!=root.children.end())return found->second;
    if(children.size()>=object_limit)unsupported("reflection child budget exhausted");
    const auto token=object_page(kind);
    try {
        children.emplace(token,Child{root.token,kind,native});
        root.children.emplace(key,token);
    } catch(...) {
        children.erase(token);
        p.memory.release(token);
        throw;
    }
    return token;
}

U32 Reflection::add_ref(Root& root) {
    if(root.references==std::numeric_limits<U32>::max())unsupported("reflection reference count overflow");
    return ++root.references;
}

U32 Reflection::query(Args a) {
    if(!a[2])return U32(E_POINTER);
    p.memory.check(a[2],4,Memory::Write);
    const auto iid=read<GUID>(a[1]);
    if(!IsEqualGUID(iid,legacy_iid) && !IsEqualGUID(iid,unknown_iid)) {
        write(a[2],U32{0});
        return U32(E_NOINTERFACE);
    }
    add_ref(roots.at(a[0]));
    write(a[2],a[0]);
    return U32(S_OK);
}

U32 Reflection::release(U32 token) {
    auto& root=roots.at(token);
    if(--root.references)return root.references;
    for(const auto& [key,child]:root.children) {
        children.erase(child);
        p.memory.release(child);
    }
    for(const auto& [key,address]:root.data)p.memory.release(address);
    shader_bytes-=root.shader.size();
    roots.erase(token);
    p.memory.release(token);
    return 0;
}

U32 Reflection::shader_desc(Root& root,U32 address) {
    return descriptor<D3D11_SHADER_DESC,38>(address,[&](auto out){return root.native->GetDesc(out);},
        [&](const auto& value) {
            std::array<U32,38> guest{};
            guest[0]=value.Version;
            guest[1]=guest_string(root,value.Creator);
            static_assert(sizeof(D3D11_SHADER_DESC)-offsetof(D3D11_SHADER_DESC,Flags)==36*4);
            std::memcpy(guest.data()+2,reinterpret_cast<const std::uint8_t*>(&value)+offsetof(D3D11_SHADER_DESC,Flags),36*4);
            return guest;
        });
}

U32 Reflection::binding_desc(Root& root,U32 input,U32 output,bool by_name) {
    const auto name=by_name && input?p.read_string(input,4096):std::string{};
    return descriptor<D3D11_SHADER_INPUT_BIND_DESC,8>(output,
        [&](auto out) {
            if(by_name)return root.native->GetResourceBindingDescByName(input?name.c_str():nullptr,out);
            return root.native->GetResourceBindingDesc(input,out);
        },
        [&](const auto& value) {
            return std::array<U32,8>{guest_string(root,value.Name),U32(value.Type),value.BindPoint,
                value.BindCount,value.uFlags,U32(value.ReturnType),U32(value.Dimension),value.NumSamples};
        });
}

U32 Reflection::signature_desc(Root& root,U32 index,U32 address,unsigned slot) {
    return descriptor<D3D11_SIGNATURE_PARAMETER_DESC,7>(address,
        [&](auto out) {
            if(slot==7)return root.native->GetInputParameterDesc(index,out);
            if(slot==8)return root.native->GetOutputParameterDesc(index,out);
            return root.native->GetPatchConstantParameterDesc(index,out);
        },
        [&](const auto& value) {
            // Compiler 42 predates the MinPrecision field.
            return std::array<U32,7>{guest_string(root,value.SemanticName),value.SemanticIndex,value.Register,
                U32(value.SystemValueType),U32(value.ComponentType),U32(value.Mask)|(U32(value.ReadWriteMask)<<8),
                value.Stream};
        });
}

U32 Reflection::buffer_desc(Root& root,ID3D11ShaderReflectionConstantBuffer& buffer,U32 address) {
    return descriptor<D3D11_SHADER_BUFFER_DESC,5>(address,[&](auto out){return buffer.GetDesc(out);},
        [&](const auto& value) {
            return std::array<U32,5>{guest_string(root,value.Name),U32(value.Type),value.Variables,value.Size,value.uFlags};
        });
}

U32 Reflection::variable_desc(Root& root,ID3D11ShaderReflectionVariable& variable,U32 address) {
    return descriptor<D3D11_SHADER_VARIABLE_DESC,9>(address,[&](auto out){return variable.GetDesc(out);},
        [&](const auto& value) {
            return std::array<U32,9>{guest_string(root,value.Name),value.StartOffset,value.Size,value.uFlags,
                guest_data(root,value.DefaultValue,value.Size),value.StartTexture,value.TextureSize,
                value.StartSampler,value.SamplerSize};
        });
}

U32 Reflection::type_desc(Root& root,ID3D11ShaderReflectionType& type,U32 address) {
    return descriptor<D3D11_SHADER_TYPE_DESC,8>(address,[&](auto out){return type.GetDesc(out);},
        [&](const auto& value) {
            return std::array<U32,8>{U32(value.Class),U32(value.Type),value.Rows,value.Columns,value.Elements,
                value.Members,value.Offset,guest_string(root,value.Name)};
        });
}

void Reflection::install_root(const std::shared_ptr<Reflection>& instance) {
    std::array<U32,22> slots{};
    slots[0]=root_method(instance,"QueryInterface",3,[this](Root&,Args a){return query(a);});
    slots[1]=root_method(instance,"AddRef",1,[this](Root& root,Args){return add_ref(root);});
    slots[2]=root_method(instance,"Release",1,[this](Root&,Args a){return release(a[0]);});
    slots[3]=root_method(instance,"GetDesc",2,[this](Root& root,Args a){return shader_desc(root,a[1]);});
    slots[4]=root_method(instance,"GetConstantBufferByIndex",2,[this](Root& root,Args a){
        return wrap(root,Kind::buffer,root.native->GetConstantBufferByIndex(a[1]));
    });
    slots[5]=root_method(instance,"GetConstantBufferByName",2,[this](Root& root,Args a){
        const auto name=a[1]?p.read_string(a[1],4096):std::string{};
        return wrap(root,Kind::buffer,root.native->GetConstantBufferByName(a[1]?name.c_str():nullptr));
    });
    slots[6]=root_method(instance,"GetResourceBindingDesc",3,[this](Root& root,Args a){return binding_desc(root,a[1],a[2],false);});
    slots[7]=root_method(instance,"GetInputParameterDesc",3,[this](Root& root,Args a){return signature_desc(root,a[1],a[2],7);});
    slots[8]=root_method(instance,"GetOutputParameterDesc",3,[this](Root& root,Args a){return signature_desc(root,a[1],a[2],8);});
    slots[9]=root_method(instance,"GetPatchConstantParameterDesc",3,[this](Root& root,Args a){return signature_desc(root,a[1],a[2],9);});
    slots[10]=root_method(instance,"GetVariableByName",2,[this](Root& root,Args a){
        const auto name=a[1]?p.read_string(a[1],4096):std::string{};
        return wrap(root,Kind::variable,root.native->GetVariableByName(a[1]?name.c_str():nullptr));
    });
    slots[11]=root_method(instance,"GetResourceBindingDescByName",3,[this](Root& root,Args a){return binding_desc(root,a[1],a[2],true);});
    const auto unavailable=root_method(instance,"Unsupported",1,[this](Root&,Args)->U32 {
        unsupported("reflection statistics and advanced shader properties");
    });
    std::fill(slots.begin()+12,slots.end(),unavailable);
    table(Kind::shader,slots);
}

void Reflection::install_buffer(const std::shared_ptr<Reflection>& instance) {
    using T=ID3D11ShaderReflectionConstantBuffer;
    constexpr auto kind=Kind::buffer;
    const std::array entries{
        child_method<T>(instance,kind,"ReflectionBuffer::GetDesc",2,[this](Root& root,T& object,Args a) {
            return buffer_desc(root,object,a[1]);
        }),
        child_method<T>(instance,kind,"ReflectionBuffer::GetVariableByIndex",2,[this](Root& root,T& object,Args a) {
            return wrap(root,Kind::variable,object.GetVariableByIndex(a[1]));
        }),
        child_method<T>(instance,kind,"ReflectionBuffer::GetVariableByName",2,[this](Root& root,T& object,Args a) {
            const auto name=a[1]?p.read_string(a[1],4096):std::string{};
            return wrap(root,Kind::variable,object.GetVariableByName(a[1]?name.c_str():nullptr));
        }),
    };
    table(kind,entries);
}

void Reflection::install_variable(const std::shared_ptr<Reflection>& instance) {
    using T=ID3D11ShaderReflectionVariable;
    constexpr auto kind=Kind::variable;
    const std::array entries{
        child_method<T>(instance,kind,"ReflectionVariable::GetDesc",2,[this](Root& root,T& object,Args a) {
            return variable_desc(root,object,a[1]);
        }),
        child_method<T>(instance,kind,"ReflectionVariable::GetType",1,[this](Root& root,T& object,Args) {
            return wrap(root,Kind::type,object.GetType());
        }),
        child_method<T>(instance,kind,"ReflectionVariable::GetBuffer",1,[this](Root& root,T& object,Args) {
            return wrap(root,Kind::buffer,object.GetBuffer());
        }),
        child_method<T>(instance,kind,"ReflectionVariable::Unsupported",1,[this](Root&,T&,Args)->U32 {
            unsupported("reflection variable interface slots");
        }),
    };
    table(kind,entries);
}

void Reflection::install_type(const std::shared_ptr<Reflection>& instance) {
    using T=ID3D11ShaderReflectionType;
    constexpr auto kind=Kind::type;
    std::array<U32,11> entries{};
    entries[0]=child_method<T>(instance,kind,"ReflectionType::GetDesc",2,[this](Root& root,T& object,Args a) {
        return type_desc(root,object,a[1]);
    });
    entries[1]=child_method<T>(instance,kind,"ReflectionType::GetMemberTypeByIndex",2,[this](Root& root,T& object,Args a) {
        return wrap(root,Kind::type,object.GetMemberTypeByIndex(a[1]));
    });
    entries[2]=child_method<T>(instance,kind,"ReflectionType::GetMemberTypeByName",2,[this](Root& root,T& object,Args a) {
        const auto name=a[1]?p.read_string(a[1],4096):std::string{};
        return wrap(root,Kind::type,object.GetMemberTypeByName(a[1]?name.c_str():nullptr));
    });
    entries[3]=child_method<T>(instance,kind,"ReflectionType::GetMemberTypeName",2,[this](Root& root,T& object,Args a) {
        return guest_string(root,object.GetMemberTypeName(a[1]));
    });
    const auto unavailable=child_method<T>(instance,kind,"ReflectionType::Unsupported",1,[this](Root&,T&,Args)->U32 {
        unsupported("reflection type comparisons and inheritance");
    });
    std::fill(entries.begin()+4,entries.end(),unavailable);
    table(kind,entries);
}

void Reflection::install(const std::shared_ptr<Reflection>& instance) {
    api(instance,"D3DReflect",4,[this](Args a){return reflect(a);});
    install_root(instance);
    install_buffer(instance);
    install_variable(instance);
    install_type(instance);
}
}

void install_d3d_reflect(Process& process) {
    auto reflection=std::make_shared<Reflection>(process);
    reflection->install(reflection);
}
}

#else
namespace wr {
void install_d3d_reflect(Process&) {}
}
#endif
