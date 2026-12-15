#pragma once

#include "win2win/runtime.hpp"
#include <d3d11.h>

#include <array>
#include <map>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace wr {

class Process;

namespace d3d11_transfer {

inline constexpr U32 input_limit=128*1024*1024;

struct NativeRelease {void operator()(IUnknown* pointer)const {if(pointer)pointer->Release();}};
using Owner=std::unique_ptr<IUnknown,NativeRelease>;
struct TextureBlock {U32 width,height,bytes;};

TextureBlock texture_block(DXGI_FORMAT format);
std::pair<std::uint64_t,std::uint64_t> block_rows(U32 width,U32 height,TextureBlock block);

struct SubresourceMap {
    U32 buffer{};
    Owner context{};
    void* native_data{};
    std::size_t bytes{};
    std::uint8_t pool_bucket{0xffu};
    bool write_back{false};
};
using Subresources=std::map<U32,SubresourceMap>;

enum class ResourceKind {buffer,texture2d,texture3d};

struct Resource {
    ID3D11Resource* native;
    ResourceKind kind;
    Subresources& mappings;
};

class Transfers {
public:
    explicit Transfers(Process& process):p(process) {}
    U32 map(ID3D11DeviceContext& context,Resource entry,std::span<const U32> arguments);
    void unmap(Resource entry,U32 subresource);
    U32 update(ID3D11DeviceContext& context,Resource entry,std::span<const U32> arguments);

private:
    Process& p;
    std::array<std::vector<U32>,13> transfer_pool; // buckets 0..12 => 4 KiB .. 16 MiB
    U32 acquire_transfer_window(std::uint8_t bucket);
    void release_transfer_window(std::uint8_t bucket,U32 address);
};

} // namespace d3d11_transfer
} // namespace wr
