#include "win2win/memory.hpp"

namespace wr {

void Memory::bounds(U32 a,std::size_t n,unsigned access) {
    if(n>0x100000000ull || std::uint64_t(a)+n>0x100000000ull)
        throw GuestFault(FaultKind::memory,a,"guest range wraps",access);
}

Memory::Region& Memory::region(U32 a,unsigned access) {
    auto it=regions_.upper_bound(a);
    if(it!=regions_.begin()) {
        auto& r=std::prev(it)->second;
        if(std::uint64_t(a)-r.base<r.size)return r;
    }
    throw GuestFault(FaultKind::memory,a,"unmapped guest memory",access);
}

Memory::Region& Memory::one_region(U32 a,std::size_t n) {
    bounds(a,n);if(!n)throw GuestFault(FaultKind::memory,a,"empty page range");
    auto& r=region(a);
    if(n>r.size-std::size_t(a-r.base))throw GuestFault(FaultKind::memory,a,"range crosses a reservation");
    return r;
}

void Memory::validate(U32 a,std::size_t n,unsigned access) {
    spans(a,n,[&](Page& p,std::size_t,std::size_t,std::size_t,U32 at){
        if(!p.committed())throw GuestFault(FaultKind::memory,at,"uncommitted guest memory",access);
        if((p.permissions&access)!=access)throw GuestFault(FaultKind::memory,at,"guest memory permission fault",access);
    },access);
}

void Memory::reclaim_arena_pages() noexcept {
    // The mapping lock is held and the reader gate is closed. A guest
    // replacement at the same address now owns the host page.
    std::ranges::sort(retired_arena_pages_);
    std::uint64_t start=0,end=0;
    for(const auto offset:retired_arena_pages_) {
        if(offset<end || page_table_[offset>>12].data==flat_arena_+offset)continue;
        if(offset!=end) {
            if(end>start)detail::decommit_flat_pages(flat_arena_+start,end-start);
            start=offset;
        }
        end=std::uint64_t(offset)+PAGE;
    }
    if(end>start)detail::decommit_flat_pages(flat_arena_+start,end-start);
    retired_arena_pages_.clear();
    arena_readers_.store(0,std::memory_order_release);
}

void Memory::try_reclaim_arena_pages() noexcept {
    std::unique_lock guard(mutex_,std::try_to_lock);
    if(guard && arena_readers_.load(std::memory_order_acquire)==ARENA_RETIRING)
        reclaim_arena_pages();
}

Memory::~Memory() {
    if(flat_arena_)detail::release_flat_arena(flat_arena_,FLAT_ARENA_SIZE);
}

bool Memory::enable_flat_arena() {
    auto guard=lock();
    if(flat_arena_)return true;
    if(!regions_.empty())return false;
    auto* arena=detail::reserve_flat_arena(FLAT_ARENA_SIZE);
    if(!arena)return false;
    try {
        flat_perms_owner_=std::make_unique<std::uint8_t[]>(PAGE_COUNT);
    } catch(...) {
        detail::release_flat_arena(arena,FLAT_ARENA_SIZE);
        throw;
    }
    flat_perms_=flat_perms_owner_.get();
    flat_arena_=arena;
    return true;
}

Memory::U32 Memory::find_free_region(U32 min_base,U32 max_end,U32 length,U32 align) {
    if(!length || align==0 || (align&(align-1u))!=0 || min_base>=max_end)return 0;
    auto guard=lock();
    const auto align_up=[align](std::uint64_t v)->std::uint64_t {
        return (v+align-1u)&~std::uint64_t(align-1u);
    };
    std::uint64_t cand=align_up(min_base);
    auto it=regions_.upper_bound(U32(std::min<std::uint64_t>(cand,0xffffffffull)));
    if(it!=regions_.begin()) {
        const auto prev=std::prev(it);
        const std::uint64_t prev_end=std::uint64_t(prev->first)+prev->second.size;
        if(prev_end>cand)cand=align_up(prev_end);
    }
    for(;it!=regions_.end();++it) {
        if(cand+length>max_end)return 0;
        if(cand+length<=it->first)return U32(cand);
        const std::uint64_t reg_end=std::uint64_t(it->first)+it->second.size;
        if(reg_end>cand)cand=align_up(reg_end);
    }
    return (cand+length<=max_end)?U32(cand):0u;
}

bool Memory::available(U32 base,std::size_t size) {
    auto guard=lock();bounds(base,size);if(!size)return false;
    auto it=regions_.lower_bound(base);
    if(it!=regions_.end() && it->first<std::uint64_t(base)+size)return false;
    if(it!=regions_.begin()){const auto& p=std::prev(it)->second;if(std::uint64_t(p.base)+p.size>base)return false;}
    return true;
}

void Memory::reserve(U32 base,std::size_t size,unsigned allocation_permissions) {
    auto guard=lock();
    if(!size || size>MAX_RESERVATION_SIZE || !available(base,size))throw GuestFault(FaultKind::memory,base,"invalid or overlapping reservation");
    regions_.emplace(base,Region{base,size,allocation_permissions,std::vector<Page>((size+PAGE-1)/PAGE)});
}

void Memory::commit(U32 base,std::size_t size,unsigned permissions) {
    auto guard=lock();auto& r=one_region(base,size);
    const auto first=(base-r.base)/PAGE,last=(std::size_t(base-r.base)+size-1)/PAGE;
    bool committed_any=false;
    if(flat_arena_ && (r.base&(PAGE-1))==0 && (r.size&(PAGE-1))==0) {
        // Commit all newly needed pages in the flat 4 GiB arena first.
        std::vector<std::size_t> newly_committed;
        const auto count=last-first+1;
        newly_committed.reserve(count);
        reserve_arena_retirements(count);
        for(auto i=first;i<=last;++i) {
            if(r.pages[i].committed())continue;
            auto* addr=flat_arena_+std::size_t(r.base)+i*PAGE;
            if(detail::commit_flat_pages(addr,PAGE)) {
                newly_committed.push_back(i);
                std::memset(addr,0,PAGE);
#ifdef WIN2WIN_HW_FAULT_MEM
                // Unchecked FlatMem accesses rely on host protection from the
                // first use of the page, including a PAGE_NOACCESS allocation.
                if(multithreaded_ || (permissions&Write) ||
                   detail::protect_flat_pages(addr,PAGE,permissions))
#endif
                    continue;
            }
            for(const auto idx:newly_committed)
                retire_arena_page(flat_arena_+std::size_t(r.base)+idx*PAGE);
            publish_arena_retirements();
            throw std::bad_alloc();
        }
        for(const auto i:newly_committed) {
            auto* addr=flat_arena_+std::size_t(r.base)+i*PAGE;
            r.pages[i].arena=addr;
            r.pages[i].permissions=permissions;
        }
        committed_any=!newly_committed.empty();
    } else {
        // Allocate everything first: allocation failure must not partially commit.
        std::vector<std::pair<std::size_t,std::unique_ptr<std::array<std::uint8_t,PAGE>>>> pending;
        for(auto i=first;i<=last;++i)if(!r.pages[i].committed())pending.emplace_back(i,std::make_unique<std::array<std::uint8_t,PAGE>>());
        for(auto& [i,p]:pending){r.pages[i].data=std::move(p);r.pages[i].permissions=permissions;}
        committed_any=!pending.empty();
    }
    sync_page_table(r,first,last);
    if(committed_any && (permissions&Execute))bump_exec_epoch();
    // Already-committed pages retain contents AND protection (VirtualAlloc).
}

void Memory::map(U32 base,std::size_t size,unsigned permissions) {
    auto guard=lock();reserve(base,size,permissions);
    try{commit(base,size,permissions);}catch(...){regions_.erase(base);throw;}
}

void Memory::map_external(U32 base,std::span<std::uint8_t> bytes,unsigned permissions) {
    auto guard=lock();
    reserve(base,bytes.size(),permissions);
    auto& region=regions_.at(base);
    for(std::size_t index=0;index<region.pages.size();++index) {
        region.pages[index].external=bytes.data()+index*PAGE;
        region.pages[index].permissions=permissions;
    }
    sync_page_table(region,0,region.pages.size()-1);
    if(permissions&Execute)bump_exec_epoch();
}

void Memory::release(U32 base) {
    auto guard=lock();
    const auto it=regions_.find(base);
    if(it==regions_.end())throw GuestFault(FaultKind::memory,base,"release requires allocation base");
    bool touched_exec=false;
    std::size_t arena_pages=0;
    for(const auto& p:it->second.pages) {
        touched_exec|=p.committed() && (p.permissions&Execute);
        if(p.arena)++arena_pages;
    }
    reserve_arena_retirements(arena_pages);
    clear_page_table(it->second.base,it->second.size);
    for(const auto& p:it->second.pages)retire_arena_page(p.arena);
    regions_.erase(it);
    if(touched_exec)bump_exec_epoch();
    publish_arena_retirements();
}

void Memory::decommit(U32 base,std::size_t size) {
    auto guard=lock();auto& r=one_region(base,size);
    const auto first=(base-r.base)/PAGE,last=(std::size_t(base-r.base)+size-1)/PAGE;
    std::size_t arena_pages=0;
    for(auto index=first;index<=last;++index) {
        if(r.pages[index].external)throw GuestFault(FaultKind::memory,base,"cannot decommit external backing");
        if(r.pages[index].arena)++arena_pages;
    }
    reserve_arena_retirements(arena_pages);
    bool touched_exec=false;
    for(auto index=first;index<=last;++index){
        if(r.pages[index].permissions&Execute)touched_exec=true;
        r.pages[index].permissions=0;
    }
    for(auto index=first;index<=last;++index){
        r.pages[index].data.reset();
        retire_arena_page(r.pages[index].arena);
        r.pages[index].arena=nullptr;
    }
    sync_page_table(r,first,last);
    if(touched_exec)bump_exec_epoch();
    publish_arena_retirements();
}

unsigned Memory::protect(U32 base,std::size_t size,unsigned permissions) {
    auto guard=lock();auto& r=one_region(base,size);validate(base,size,0);
    const auto first=(base-r.base)/PAGE,last=(std::size_t(base-r.base)+size-1)/PAGE;
    const unsigned old=r.pages[first].permissions;
    bool touched_exec=(permissions&Execute)!=0;
    for(auto i=first;i<=last;++i){
        if(r.pages[i].permissions&Execute)touched_exec=true;
        r.pages[i].permissions=permissions;
        if(!multithreaded_ && r.pages[i].arena)
            (void)detail::protect_flat_pages(r.pages[i].arena,PAGE,permissions);
    }
    sync_page_table(r,first,last);
    if(touched_exec)bump_exec_epoch();
    return old;
}

Memory::PageRange Memory::query(U32 at) const {
    std::lock_guard guard(mutex_);
    const auto next=regions_.upper_bound(at);
    if(next!=regions_.begin()) {
        const auto& region=std::prev(next)->second;
        const auto offset=std::size_t(at-region.base);
        if(offset<region.size) {
            const auto& first=region.pages[offset/PAGE];
            const bool committed=first.committed();
            auto end=offset/PAGE+1;
            while(end<region.pages.size()) {
                const auto& page=region.pages[end];
                if(page.committed()!=committed || page.permissions!=first.permissions)break;
                ++end;
            }
            return {std::uint64_t(region.base)+std::min(end*PAGE,region.size),
                    committed?PageState::committed:PageState::reserved,
                    region.base,region.allocation_permissions,first.permissions};
        }
    }
    return {next==regions_.end()?0x100000000ull:next->first,PageState::free};
}

void Memory::reserve_arena_retirements(std::size_t count) {
    if(!multithreaded_ || !count)return;
    const auto needed=retired_arena_pages_.size()+count;
    if(needed>retired_arena_pages_.capacity())
        retired_arena_pages_.reserve(std::max(needed,retired_arena_pages_.capacity()*2));
}

void Memory::retire_arena_page(std::uint8_t* page) noexcept {
    if(!page)return;
    if(multithreaded_)retired_arena_pages_.push_back(U32(page-flat_arena_));
    else detail::decommit_flat_pages(page,PAGE);
}

void Memory::publish_arena_retirements() noexcept {
    if(!retired_arena_pages_.empty() &&
       (arena_readers_.fetch_or(ARENA_RETIRING,std::memory_order_acq_rel)&~ARENA_RETIRING)==0)
        reclaim_arena_pages();
}

void Memory::sync_page_table(const Region& r,std::size_t first,std::size_t last) {
    if((r.base&(PAGE-1))!=0)return;
    const std::size_t base_page=std::size_t(r.base>>12);
    for(std::size_t i=first;i<=last;++i) {
        const auto& p=r.pages[i];
        auto& entry=page_table_[base_page+i];
        entry.data=nullptr;
        std::uint8_t fperm=0;
        if(p.committed()) {
            entry.valid_bytes=U32(std::min<std::size_t>(PAGE,r.size-i*PAGE));
            entry.permissions=std::uint16_t(p.permissions);
            entry.owned=p.owned();
            entry.data=const_cast<std::uint8_t*>(p.bytes());
            if(p.arena && entry.valid_bytes==PAGE) {
                fperm=std::uint8_t(p.permissions);
                if((p.permissions&Write) && !(p.permissions&Execute))fperm|=FLAT_WRITABLE;
            }
        } else {
            entry.valid_bytes=0;
            entry.permissions=0;
            entry.owned=false;
        }
        if(flat_perms_)std::atomic_ref<std::uint8_t>(flat_perms_[base_page+i]).store(fperm,std::memory_order_release);
    }
}

void Memory::clear_page_table(U32 base,std::size_t size) {
    if((base&(PAGE-1))!=0 || !size)return;
    const std::size_t base_page=std::size_t(base>>12);
    const std::size_t pages=(size+PAGE-1)/PAGE;
    for(std::size_t i=0;i<pages;++i) {
        auto& entry=page_table_[base_page+i];
        entry.data=nullptr;
        entry.valid_bytes=0;
        entry.permissions=0;
        entry.owned=false;
        if(flat_perms_)std::atomic_ref<std::uint8_t>(flat_perms_[base_page+i]).store(0,std::memory_order_release);
    }
}

} // namespace wr
