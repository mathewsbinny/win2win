#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "d3d11_transfer.hpp"
#include "boundary_profile.hpp"

#include <algorithm>
#include <cstring>
#include <tuple>

namespace wr::d3d11_transfer {
namespace {

struct Texture2DLayout {U32 width,height;TextureBlock block;};
struct Texture3DLayout {U32 width,height,depth;TextureBlock block;};

Texture3DLayout texture3d_layout(Process& p,ID3D11Texture3D& texture,U32 subresource) {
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

Texture2DLayout texture2d_layout(Process& p,ID3D11Texture2D& texture,U32 subresource) {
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

std::optional<std::uint8_t> transfer_bucket_for(std::size_t bytes) noexcept {
    if(bytes>(16u<<20))return std::nullopt;
    std::uint8_t b=0;
    std::size_t cap=4096u;
    while(cap<bytes && b<12u){cap<<=1;++b;}
    return b;
}

} // namespace

// These formats have one fixed-size texel or compression block. Planar and
// packed video formats need their own row layout before they can be copied.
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

std::pair<std::uint64_t,std::uint64_t> block_rows(U32 width,U32 height,TextureBlock block) {
    const auto cols=(std::uint64_t(width)+block.width-1)/block.width;
    const auto rows=(std::uint64_t(height)+block.height-1)/block.height;
    return {cols*block.bytes,rows};
}

U32 Transfers::acquire_transfer_window(std::uint8_t b) {
    auto& fl=transfer_pool[b];
    if(!fl.empty()){const U32 v=fl.back();fl.pop_back();return v;}
    return p.allocate_bytes(U32(4096u<<b));
}
void Transfers::release_transfer_window(std::uint8_t b,U32 va) {
    auto& fl=transfer_pool[b];
    if(fl.size()<8u)fl.push_back(va);
    else p.memory.release(va);
}

U32 Transfers::map(ID3D11DeviceContext& context,Resource entry,std::span<const U32> a) {
    if(entry.mappings.contains(a[2]) || (entry.kind==ResourceKind::buffer && a[2]))return U32(E_INVALIDARG);
    if(!a[5])return U32(E_INVALIDARG);
    p.memory.check(a[5],12,Memory::Write);
    auto* resource=entry.native;
    std::uint64_t row_bytes{},rows=1,slices=1;
    if(entry.kind==ResourceKind::buffer) {
        D3D11_BUFFER_DESC desc{};
        static_cast<ID3D11Buffer*>(resource)->GetDesc(&desc);
        row_bytes=desc.ByteWidth;
    } else if(entry.kind==ResourceKind::texture3d) {
        const auto layout=texture3d_layout(p,*static_cast<ID3D11Texture3D*>(resource),a[2]);
        std::tie(row_bytes,rows)=block_rows(layout.width,layout.height,layout.block);
        slices=layout.depth;
    } else {
        const auto layout=texture2d_layout(p,*static_cast<ID3D11Texture2D*>(resource),a[2]);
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

void Transfers::unmap(Resource entry,U32 subresource) {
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
    context->Unmap(entry.native,subresource);
    entry.mappings.erase(it);
}

U32 Transfers::update(ID3D11DeviceContext& context,Resource entry,std::span<const U32> a) {
    auto* resource=entry.native;
    D3D11_BOX box{};
    std::uint64_t bytes{};
    if(entry.kind==ResourceKind::buffer) {
        if(a[2])throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer subresource");
        D3D11_BUFFER_DESC desc{};
        static_cast<ID3D11Buffer*>(resource)->GetDesc(&desc);
        bytes=desc.ByteWidth;
        if(a[3]) {
            p.memory.copy_out(a[3],{reinterpret_cast<std::uint8_t*>(&box),sizeof(box)});
            if(box.right>desc.ByteWidth || box.left>box.right ||
               box.top || box.bottom!=1 || box.front || box.back!=1)
                throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer upload box");
            bytes=box.right-box.left;
            if(!bytes)return 0;
        }
        if(!a[4])throw GuestFault(FaultKind::unsupported,p.cpu.eip,"invalid D3D11 buffer upload source");
        if(bytes>input_limit)
            throw GuestFault(FaultKind::unsupported,p.cpu.eip,"D3D11 buffer upload exceeds input limit");
    } else if(entry.kind==ResourceKind::texture3d) {
        auto& texture=*static_cast<ID3D11Texture3D*>(resource);
        const auto layout=texture3d_layout(p,texture,a[2]);
        U32 width=layout.width,height=layout.height,depth=layout.depth;
        if(a[3]) {
            p.memory.copy_out(a[3],{reinterpret_cast<std::uint8_t*>(&box),sizeof(box)});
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
        const auto layout=texture2d_layout(p,texture,a[2]);
        U32 width=layout.width,height=layout.height;
        if(a[3]) {
            p.memory.copy_out(a[3],{reinterpret_cast<std::uint8_t*>(&box),sizeof(box)});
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

} // namespace wr::d3d11_transfer
#endif
