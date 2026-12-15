#include "win32_heap.hpp"
#include "stream_hglobal.hpp"
#include "win32_common.hpp"

#include <algorithm>
#include <optional>

namespace wr {

U32 heap_create(Process& p,U32 flags,U32 initial,U32 maximum) {
    if(flags&~0x00000001u || (maximum && initial>maximum)){p.set_error(87);return 0;}
    // Heap layout is guest-owned, but the documented page-rounded maximum is
    // an upper bound for both in-place and moving reallocations.
    const auto rounded=(std::uint64_t(maximum)+4095u)&~std::uint64_t(4095u);
    if(rounded>0xffffffffu){p.set_error(8);return 0;}
    const auto id=p.state().next_heap;p.state().next_heap+=16;p.state().heaps[id]=Win32State::Heap{U32(rounded),{},{},{},{}};return id;
}
namespace {
constexpr U32 kHeapMaxSlabBlock=16384u;
std::optional<std::uint8_t> heap_bucket_for(U32 size) noexcept {
    if(size>kHeapMaxSlabBlock)return std::nullopt;
    const U32 req=std::max(size,1u);
    for(std::uint8_t b=0;b<11u;++b)if(Win32State::Heap::slot_size(b)>=req)return b;
    return std::nullopt;
}
U32 heap_slab_alloc(Process& p,Win32State::Heap& h,std::uint8_t bucket) {
    auto& fl=h.free_lists[bucket];
    if(fl.empty()) {
        const U32 slab=owned_allocation(p,Win32State::Heap::slab_size);
        if(!slab)return 0u;
        h.slabs.push_back(slab);
        const U32 stride=Win32State::Heap::slot_size(bucket);
        const U32 count=Win32State::Heap::slab_size/stride;
        fl.reserve(count);
        for(U32 i=count;i>0;--i)fl.push_back(slab+(i-1u)*stride);
    }
    const U32 ptr=fl.back();
    fl.pop_back();
    return ptr;
}
}
U32 owned_allocation(Process& p,U32 size) {
    const auto pointer=p.virtual_alloc(0,std::max(size,1u),0x3000,0x04);
    // This reservation belongs to an API allocator, not the guest VirtualAlloc
    // caller. Only the corresponding Heap/Global/Local free may release it.
    if(pointer)p.state().virtual_reservations.erase(pointer);
    return pointer;
}
U32 heap_allocate(Process& p,U32 heap,U32 flags,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~9u){p.set_error(87);return 0;}
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks){(void)at;total+=n;}
        if(total>maximum){p.set_error(8);return 0;}
    }
    if(p.options.play_mode || it->second.blocks.size()>=256u) {
        if(const auto b=heap_bucket_for(size)) {
            const auto pointer=heap_slab_alloc(p,it->second,*b);
            if(!pointer)return 0;
            if((flags&8u) && size)zero(p.memory,pointer,size);
            it->second.blocks[pointer]=size;
            it->second.block_buckets[pointer]=*b;
            return pointer;
        }
    }
    const auto pointer=owned_allocation(p,size);if(pointer)it->second.blocks[pointer]=size;return pointer;
}
U32 heap_free(Process& p,U32 heap,U32 flags,U32 pointer) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~1u){p.set_error(87);return 0;}
    if(!pointer)return 1;auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    if(const auto bit=it->second.block_buckets.find(pointer); bit!=it->second.block_buckets.end()) {
        it->second.free_lists[bit->second].push_back(pointer);
        it->second.block_buckets.erase(bit);
    } else {
        p.memory.release(pointer);
    }
    it->second.blocks.erase(block);return 1;
}
U32 heap_reallocate(Process& p,U32 heap,U32 flags,U32 pointer,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~0x19u){p.set_error(87);return 0;}
    auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    const auto prior=block->second;
    const auto old_bit=it->second.block_buckets.find(pointer);
    const bool old_is_slab=(old_bit!=it->second.block_buckets.end());
    const auto capacity=old_is_slab?Win32State::Heap::slot_size(old_bit->second):p.memory.allocation(pointer).size;
    // Check the budget before the in-place shortcut as well as before a move.
    // Failure must preserve the original allocation, bytes and requested size.
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks)if(at!=pointer)total+=n;
        if(total>maximum){p.set_error(8);return 0;}
    }
    if(size<=capacity){if((flags&8u) && size>prior)zero(p.memory,pointer+prior,size-prior);block->second=size;return pointer;}
    if(flags&0x10){p.set_error(8);return 0;}
    const auto new_b=(p.options.play_mode || it->second.blocks.size()>=256u)?heap_bucket_for(size):std::nullopt;
    const auto replacement=new_b?heap_slab_alloc(p,it->second,*new_b):owned_allocation(p,size);
    if(!replacement)return 0;
    try {
        p.memory.move_bytes(replacement,pointer,std::min(prior,size));
        if((flags&8u) && size>prior)zero(p.memory,replacement+prior,size-prior);
        if(old_is_slab) {
            it->second.free_lists[old_bit->second].push_back(pointer);
            it->second.block_buckets.erase(old_bit);
        } else {
            p.memory.release(pointer);
        }
    } catch(...) {
        if(new_b)it->second.free_lists[*new_b].push_back(replacement);
        else p.memory.release(replacement);
        throw;
    }
    it->second.blocks.erase(pointer);
    it->second.blocks[replacement]=size;
    if(new_b)it->second.block_buckets[replacement]=*new_b;
    return replacement;
}

namespace {
constexpr U32 legacy_movable=0x02,legacy_zero=0x40,legacy_modify=0x80;
constexpr U32 legacy_shared=0x2000,legacy_discarded=0x4000,legacy_invalid_handle=0x8000;
constexpr U32 legacy_max_size=512u*1024*1024;

U32 next_movable_memory_handle(Win32State& state) {
    // Win32 movable handles carry a low tag bit distinct from aligned pointers.
    const auto handle=state.next_handle|4u;
    state.next_handle+=16;
    return handle;
}

U32 allocate_legacy_block(Process& process,U32 flags,U32 size,bool global=false) {
    const auto allowed=legacy_movable|legacy_zero|(global?legacy_shared:0u);
    if(flags&~allowed)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported GlobalAlloc/LocalAlloc flags");
    if(size>legacy_max_size) {process.set_error(8);return 0;}
    const bool movable=(flags&legacy_movable)!=0;
    if(!movable)size=std::max(size,1u);
    const auto pointer=size?owned_allocation(process,size):0u;
    if(size && !pointer)return 0;
    auto& state=process.state();
    const auto handle=movable?next_movable_memory_handle(state):pointer;
    try {state.legacy_blocks.emplace(handle,Win32State::LegacyBlock{pointer,size,0,movable,global});}
    catch(...) {if(pointer)process.memory.release(pointer);throw;}
    return handle;
}

U32 free_legacy_block(Process& process,U32 handle) {
    if(!handle)return 0;
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return handle;}
    if(found->second.clipboard_owned) {process.set_error(5);return handle;}
    if(found->second.pointer)process.memory.release(found->second.pointer);
    blocks.erase(found);
    return 0;
}

U32 lock_legacy_block(Process& process) {
    const auto handle=arg(process,0);
    if(!handle)return 0;
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return 0;}
    auto& block=found->second;
    if(!block.pointer) {process.set_error(157);return 0;} // ERROR_DISCARDED
    if(block.movable && block.locks!=255)++block.locks;
    return block.pointer;
}

U32 unlock_legacy_block(Process& process,bool local) {
    const auto handle=arg(process,0);
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(!handle && !local)return 1;
    if(found==blocks.end()) {process.set_error(6);return 0;}
    auto& block=found->second;
    if(!block.movable && !local)return 1;
    if(!block.locks) {process.set_error(158);return 0;} // ERROR_NOT_LOCKED
    if(--block.locks)return 1;
    process.set_error(0);
    return 0;
}

U32 query_legacy_block(Process& process,bool flags) {
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(arg(process,0));
    if(found==blocks.end()) {
        process.set_error(6);
        return flags?legacy_invalid_handle:0u;
    }
    const auto& block=found->second;
    if(!flags)return block.size;
    return block.attributes|(block.pointer?block.locks:legacy_discarded);
}

U32 copy_legacy_block(Process& process,const Win32State::LegacyBlock& block,U32 size) {
    const auto pointer=owned_allocation(process,size);
    if(!pointer)return 0;
    if(block.pointer) {
        try {process.memory.move_bytes(pointer,block.pointer,block.size);}
        catch(...) {process.memory.release(pointer);throw;}
        process.memory.release(block.pointer);
    }
    return pointer;
}

U32 reallocate_legacy_block(Process& process,bool local,U32 handle,U32 size,U32 flags) {
    auto& state=process.state();
    auto& blocks=state.legacy_blocks;
    auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return 0;}
    if(found->second.clipboard_owned) {process.set_error(5);return 0;}
    if(flags&~(legacy_movable|legacy_zero|legacy_modify))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported GlobalReAlloc/LocalReAlloc flags");
    auto& block=found->second;
    if(flags&legacy_modify) {
        if(local || block.movable || !(flags&legacy_movable))return handle;
        const auto pointer=copy_legacy_block(process,block,block.size);
        if(!pointer)return 0;
        auto node=blocks.extract(found);
        node.key()=next_movable_memory_handle(state);
        node.mapped().pointer=pointer;
        node.mapped().movable=true;
        node.mapped().attributes=legacy_shared;
        return blocks.insert(std::move(node)).position->first;
    }
    if(size>legacy_max_size) {process.set_error(8);return 0;}
    if(!size && block.movable) {
        if(block.locks)return 0;
        if(block.pointer)process.memory.release(block.pointer);
        block.pointer=block.size=0;
        return handle;
    }
    size=std::max(size,1u);
    const auto old_pointer=block.pointer;
    if(old_pointer && size<=process.memory.allocation(old_pointer).size) {
        if((flags&legacy_zero) && size>block.size)
            zero(process.memory,old_pointer+block.size,size-block.size);
        block.size=size;
        return handle;
    }
    if((!block.movable || block.locks) && !(flags&legacy_movable)) {
        process.set_error(8);
        return 0;
    }
    const auto pointer=copy_legacy_block(process,block,size);
    if(!pointer)return 0;
    block.pointer=pointer;
    block.size=size;
    if(block.movable)return handle;
    auto node=blocks.extract(found);
    node.key()=pointer;
    return blocks.insert(std::move(node)).position->first;
}
}

U32 allocate_fixed_legacy_block(Process& process, std::size_t size) {
    if(size>legacy_max_size) {
        process.set_error(8);
        return 0;
    }
    return allocate_legacy_block(process,0,U32(size));
}

U32 allocate_stream_hglobal(Process& process) {
    return allocate_legacy_block(process,legacy_movable,0,true);
}

U32 resize_stream_hglobal(Process& process,U32 handle,U32 size) {
    return reallocate_legacy_block(process,false,handle,size,legacy_movable|legacy_zero);
}

void release_stream_hglobal(Process& process,U32 handle) {
    (void)free_legacy_block(process,handle);
}

void install_heap_apis(Process& p) {
    kernel(p,"HeapCreate",3,[](auto& q){return heap_create(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"GetProcessHeap",0,[](auto& q){if(!q.state().process_heap)q.state().process_heap=heap_create(q,0,0,0);return q.state().process_heap;});
    kernel(p,"HeapAlloc",3,[](auto& q){return heap_allocate(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"HeapFree",3,[](auto& q){return heap_free(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"HeapReAlloc",4,[](auto& q){return heap_reallocate(q,arg(q,0),arg(q,1),arg(q,2),arg(q,3));});
    kernel(p,"HeapSize",3,[](auto& q){auto it=q.state().heaps.find(arg(q,0));if(it==q.state().heaps.end() || arg(q,1)&~1u){q.set_error(87);return 0xffffffffu;}auto b=it->second.blocks.find(arg(q,2));if(b==it->second.blocks.end()){q.set_error(87);return 0xffffffffu;}return b->second;});
    kernel(p,"HeapDestroy",1,[](auto& q){const auto heap=arg(q,0);auto it=q.state().heaps.find(heap);if(it==q.state().heaps.end() || heap==q.state().process_heap){q.set_error(6);return 0;}for(auto& [at,size]:it->second.blocks){(void)size;if(!it->second.block_buckets.contains(at))q.memory.release(at);}for(const auto slab:it->second.slabs)q.memory.release(slab);q.state().heaps.erase(it);return 1;});
    for(bool local:{false,true}) {
        kernel(p,local?"LocalAlloc":"GlobalAlloc",2,[local](auto& q){return allocate_legacy_block(q,arg(q,0),arg(q,1),!local);});
        kernel(p,local?"LocalFree":"GlobalFree",1,[](auto& q){return free_legacy_block(q,arg(q,0));});
        kernel(p,local?"LocalLock":"GlobalLock",1,lock_legacy_block);
        kernel(p,local?"LocalUnlock":"GlobalUnlock",1,[local](auto& q){return unlock_legacy_block(q,local);});
        kernel(p,local?"LocalSize":"GlobalSize",1,[](auto& q){return query_legacy_block(q,false);});
        kernel(p,local?"LocalFlags":"GlobalFlags",1,[](auto& q){return query_legacy_block(q,true);});
        kernel(p,local?"LocalReAlloc":"GlobalReAlloc",3,[local](auto& q){return reallocate_legacy_block(q,local,arg(q,0),arg(q,1),arg(q,2));});
    }
}

} // namespace wr
