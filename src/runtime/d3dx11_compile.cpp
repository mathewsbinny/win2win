#include "guest_path.hpp"
#include "win2win/process.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3dcompiler.h>

#include <array>
#include <cstring>
#include <exception>
#include <list>
#include <map>
#include <optional>
#include <utility>

namespace wr {
namespace {
constexpr char library[]="d3dx11_42.dll";
constexpr GUID blob_iid{0x8ba5fb08,0x5195,0x40e2,{0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02}};
constexpr GUID unknown_iid{0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
constexpr U32 shader_size_limit=16*1024*1024, buffer_limit=128*1024*1024;
using Compile=HRESULT (WINAPI*)(LPCSTR,SIZE_T,LPCSTR,const D3D_SHADER_MACRO*,ID3DInclude*,
                                LPCSTR,LPCSTR,UINT,UINT,void*,ID3DBlob**,ID3DBlob**,HRESULT*);

const auto compiler=[] {
    struct Compiler {
        HMODULE module=::LoadLibraryExW(L"d3dx11_42.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        Compile compile=module?reinterpret_cast<Compile>(::GetProcAddress(module,"D3DX11CompileFromMemory")):nullptr;
        ~Compiler(){if(module)::FreeLibrary(module);}
    };
    static const Compiler loader;
    return loader.compile;
};

bool within_root(const std::filesystem::path& root,const std::filesystem::path& path) {
    const auto relative=path.lexically_relative(root);
    return !relative.empty() && relative!=L"." && *relative.begin()!=L"..";
}

std::optional<std::vector<char>> read_file(const std::filesystem::path& root,
                                          const std::filesystem::path& path) {
    struct File {
        HANDLE handle;
        ~File(){if(handle!=INVALID_HANDLE_VALUE)::CloseHandle(handle);}
    };
    const File file{::CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                  FILE_FLAG_SEQUENTIAL_SCAN,nullptr)};
    if(file.handle==INVALID_HANDLE_VALUE || ::GetFileType(file.handle)!=FILE_TYPE_DISK)return {};
    const auto length=::GetFinalPathNameByHandleW(file.handle,nullptr,0,0);
    if(!length || length>32768)return {};
    std::wstring final_path(length,L'\0');
    const auto count=::GetFinalPathNameByHandleW(file.handle,final_path.data(),length,0);
    if(!count || count>=length)return {};
    final_path.resize(count);
    if(final_path.starts_with(L"\\\\?\\UNC\\"))final_path.replace(0,8,L"\\\\");
    else if(final_path.starts_with(L"\\\\?\\"))final_path.erase(0,4);
    // Validate the file's actual location using its opened handle before reading any data.
    if(!within_root(root,final_path))return {};
    LARGE_INTEGER size{};
    if(!::GetFileSizeEx(file.handle,&size) || size.QuadPart<0 || size.QuadPart>shader_size_limit)return {};
    std::vector<char> contents(std::size_t(size.QuadPart)+1);
    DWORD bytes_read{};
    if(!::ReadFile(file.handle,contents.data(),DWORD(size.QuadPart),&bytes_read,nullptr) ||
       bytes_read!=DWORD(size.QuadPart))return {};
    // D3DX requires a non-null source pointer even for empty input.
    contents.resize(std::size_t(size.QuadPart));
    return contents;
}

struct GuestScratch {
    Process& p;
    const U32 address;
    GuestScratch(Process& process,std::size_t bytes):p(process),address(p.allocate_bytes(bytes)) {}
    ~GuestScratch(){p.memory.release(address);}
};

class Includes final:public ID3DInclude {
    struct Include {
        std::filesystem::path path;
        std::vector<char> text;
        U32 guest_data{};
    };
    Process& p;
    const U32 token;
    const std::filesystem::path source;
    std::map<const void*,Include> open_files;
    std::size_t total_bytes{};
    std::size_t opens{};

    Include standard(D3D_INCLUDE_TYPE type,const char* name,const void* parent) {
        const auto previous=open_files.find(parent);
        const auto base=type==D3D_INCLUDE_LOCAL && previous!=open_files.end()?previous->second.path:source;
        const auto relative=std::filesystem::path(name);
        if(relative.has_root_path() || std::strchr(name,':'))return {};
        std::error_code error;
        auto path=std::filesystem::canonical(base.parent_path()/relative,error);
        if(error)return {};
        if(!within_root(p.options.data_root,path))return {};
        auto bytes=read_file(p.options.data_root,path);
        if(!bytes)return {};
        return {std::move(path),std::move(*bytes),0};
    }

    HRESULT guest_close(U32 guest_data) {
        const auto table=p.memory.load(token,32);
        const std::array<U32,2> args{token,guest_data};
        return HRESULT(p.callback(p.memory.load(table+4,32),args));
    }

    HRESULT open_guest(D3D_INCLUDE_TYPE type,const char* name,const void* parent,Include& result) {
        const auto length=std::strlen(name)+1;
        if(length>4096)return E_INVALIDARG;
        const GuestScratch scratch(p,length+8);
        const auto text=scratch.address+8;
        p.memory.copy_in(text,{reinterpret_cast<const std::uint8_t*>(name),length});
        const auto previous=open_files.find(parent);
        const auto parent_token=previous==open_files.end()?0:previous->second.guest_data;
        const std::array<U32,6> args{token,U32(type),text,parent_token,scratch.address,scratch.address+4};
        const auto table=p.memory.load(token,32);
        const auto hr=HRESULT(p.callback(p.memory.load(table,32),args));
        if(FAILED(hr))return hr;
        result.guest_data=p.memory.load(scratch.address,32);
        const auto size=p.memory.load(scratch.address+4,32);
        if(!result.guest_data || !size || size>shader_size_limit || size>buffer_limit-total_bytes) {
            if(result.guest_data)guest_close(result.guest_data);
            return E_INVALIDARG;
        }
        try {
            result.text.resize(size);
            p.memory.copy_out(result.guest_data,{reinterpret_cast<std::uint8_t*>(result.text.data()),size});
        } catch(...) {
            guest_close(result.guest_data);
            throw;
        }
        return S_OK;
    }

public:
    Includes(Process& process,U32 include,std::filesystem::path path):p(process),token(include),source(std::move(path)) {}
    std::exception_ptr failure;

    HRESULT STDMETHODCALLTYPE Open(D3D_INCLUDE_TYPE type,LPCSTR name,LPCVOID parent,LPCVOID* output,
                                  UINT* size) noexcept override {
        if(failure)return E_FAIL;
        if(!name || ++opens>4096 || open_files.size()>=64)return E_INVALIDARG;
        try {
            Include file;
            if(token==1)file=standard(type,name,parent);
            else if(const auto hr=open_guest(type,name,parent,file);FAILED(hr))return hr;
            if(file.text.empty() || file.text.size()>buffer_limit-total_bytes)
                return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
            const auto key=file.text.data();
            const auto count=UINT(file.text.size());
            open_files.emplace(key,std::move(file));
            total_bytes+=count;
            *output=key;
            *size=count;
            return S_OK;
        } catch(...) {
            failure=std::current_exception();
            return E_FAIL;
        }
    }
    HRESULT STDMETHODCALLTYPE Close(LPCVOID data) noexcept override {
        const auto found=open_files.find(data);
        if(found==open_files.end())return E_INVALIDARG;
        const auto handle=found->second.guest_data;
        open_files.erase(found);
        if(!handle || failure)return S_OK;
        try {
            return guest_close(handle);
        } catch(...) {
            failure=std::current_exception();
            return E_FAIL;
        }
    }
};

struct ReleaseBlob {void operator()(ID3DBlob* blob) const {blob->Release();}};
using NativeBlob=std::unique_ptr<ID3DBlob,ReleaseBlob>;

class ShaderCompiler {
    struct Blob {NativeBlob native;U32 refs{1},data{};};
    Process& p;
    U32 vtable{};
    std::map<U32,Blob> blobs;

    Blob& object(U32 token) {
        const auto found=blobs.find(token);
        if(found==blobs.end())throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3DX shader blob");
        return found->second;
    }

    U32 wrap(NativeBlob object) {
        if(!object)return 0;
        if(blobs.size()>=65536 || object->GetBufferSize()>buffer_limit)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3DX shader blob budget exceeded");
        const auto token=p.allocate_bytes(4);
        try {
            p.memory.store(token,vtable,32);
            p.memory.protect(token,4096,Memory::Read);
            blobs.emplace(token,Blob{std::move(object)});
        } catch(...) {
            p.memory.release(token);
            throw;
        }
        return token;
    }

    U32 release(U32 token) {
        auto& blob=object(token);
        const auto count=--blob.refs;
        if(count)return count;
        if(blob.data)p.memory.release(blob.data);
        p.memory.release(token);
        blobs.erase(token);
        return 0;
    }

    U32 compile() {
        std::array<U32,11> a{};
        for(unsigned i=0;i<a.size();++i)a[i]=p.argument(i);
        if(!a[0] || !a[4] || !a[8] || a[7])return U32(E_INVALIDARG);
        p.memory.check(a[8],4,Memory::Write);
        if(a[9])p.memory.check(a[9],4,Memory::Write);
        if(a[10])p.memory.check(a[10],4,Memory::Read|Memory::Write);
        const auto path=[&]() -> std::optional<std::filesystem::path> {
            try {
                return resolve_ansi_guest_path(p,a[0]);
            } catch(const GuestFault& fault) {
                if(fault.kind!=FaultKind::unsupported)throw;
                return {};
            } catch(const std::filesystem::filesystem_error&) {
                return {};
            }
        }();
        if(!path)return U32(E_ACCESSDENIED);
        const auto bytes=read_file(p.options.data_root,*path);
        if(!bytes)return U32(HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

        std::list<std::pair<std::string,std::string>> strings;
        std::vector<D3D_SHADER_MACRO> macros;
        if(a[1]) {
            bool terminated=false;
            for(U32 i=0;i<256;++i) {
                const auto at=std::uint64_t(a[1])+8*i;
                if(at+8>0x100000000ull)return U32(E_INVALIDARG);
                const auto name=p.memory.load(U32(at),32), value=p.memory.load(U32(at+4),32);
                if(!name && !value) {
                    macros.push_back({nullptr,nullptr});
                    terminated=true;
                    break;
                }
                if(!name || !value)return U32(E_INVALIDARG);
                auto& macro=strings.emplace_back(p.read_string(name,4096),p.read_string(value,4096));
                macros.push_back({macro.first.c_str(),macro.second.c_str()});
            }
            if(!terminated)return U32(E_INVALIDARG);
        }

        const auto entry=a[3]?p.read_string(a[3],4096):std::string{};
        const auto target=p.read_string(a[4],256);
        const auto name=p.read_string(a[0],32768);
        const auto native_compile=compiler();
        if(!native_compile)return U32(HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND));
        Includes includes(p,a[2],*path);
        ID3DBlob *shader=nullptr,*diagnostics=nullptr;
        HRESULT result=a[10]?HRESULT(p.memory.load(a[10],32)):S_OK;
        const auto hr=native_compile(bytes->empty()?"":bytes->data(),bytes->size(),name.c_str(),a[1]?macros.data():nullptr,
            a[2]?&includes:nullptr,a[3]?entry.c_str():nullptr,target.c_str(),a[5],a[6],nullptr,
            &shader,a[9]?&diagnostics:nullptr,a[10]?&result:nullptr);
        NativeBlob output(shader), messages(diagnostics);
        if(includes.failure)std::rethrow_exception(includes.failure);
        const auto shader_ref=wrap(std::move(output));
        U32 errors_ref{};
        try {
            errors_ref=wrap(std::move(messages));
        } catch(...) {
            if(shader_ref)release(shader_ref);
            throw;
        }
        p.memory.store(a[8],shader_ref,32);
        if(a[9])p.memory.store(a[9],errors_ref,32);
        if(a[10])p.memory.store(a[10],U32(result),32);
        return U32(hr);
    }

public:
    explicit ShaderCompiler(Process& process):p(process) {}

    void install(const std::shared_ptr<ShaderCompiler>& self) {
        const auto method=[&](const char* name,unsigned count,auto body) {
            p.register_api(library,name,count,[self,body](Process& q) {
                return body(*self,q);
            });
            return p.resolve(library,name);
        };
        const std::array<U32,5> slots{
            method("ID3DBlob::QueryInterface",3,[](auto& pp,Process& q)->U32 {
                auto& blob=pp.object(q.argument(0));
                if(!q.argument(1) || !q.argument(2))return U32(E_POINTER);
                GUID iid{};
                q.memory.copy_out(q.argument(1),{reinterpret_cast<std::uint8_t*>(&iid),sizeof(iid)});
                const auto supported=IsEqualGUID(iid,blob_iid) || IsEqualGUID(iid,unknown_iid);
                q.memory.store(q.argument(2),supported?q.argument(0):0,32);
                if(supported)++blob.refs;
                return supported?U32(S_OK):U32(E_NOINTERFACE);
            }),
            method("ID3DBlob::AddRef",1,[](auto& pp,Process& q){return ++pp.object(q.argument(0)).refs;}),
            method("ID3DBlob::Release",1,[](auto& pp,Process& q){return pp.release(q.argument(0));}),
            method("ID3DBlob::GetBufferPointer",1,[](auto& pp,Process& q) {
                auto& blob=pp.object(q.argument(0));
                if(!blob.data && blob.native->GetBufferSize())
                    blob.data=q.map_external_bytes({static_cast<std::uint8_t*>(blob.native->GetBufferPointer()),
                                                     blob.native->GetBufferSize()});
                return blob.data;
            }),
            method("ID3DBlob::GetBufferSize",1,[](auto& pp,Process& q) {
                return U32(pp.object(q.argument(0)).native->GetBufferSize());
            }),
        };
        vtable=p.allocate_bytes(sizeof(slots));
        for(unsigned i=0;i<slots.size();++i)p.memory.store(vtable+4*i,slots[i],32);
        p.memory.protect(vtable,4096,Memory::Read);
        method("D3DX11CompileFromFileA",11,[](auto& pp,Process&){return pp.compile();});
    }
};
}
void install_d3dx11_compile(Process& p) {
    const auto instance=std::make_shared<ShaderCompiler>(p);
    instance->install(instance);
}
}
#else
namespace wr {void install_d3dx11_compile(Process&) {}}
#endif
