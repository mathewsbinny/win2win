#pragma once
// Header-only consumers must use the same exception model as the runtime.
// Without C++ unwinding, a handled GuestFault can silently retain a mutex lock.
#if defined(_MSC_VER) && !defined(_CPPUNWIND)
#error "Win2Win requires C++ stack unwinding; compile with /EHsc (including sanitizer builds)."
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iosfwd>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace wr {
namespace detail {
std::uint8_t* reserve_flat_arena(std::size_t bytes) noexcept;
bool commit_flat_pages(std::uint8_t* addr, std::size_t bytes) noexcept;
void decommit_flat_pages(std::uint8_t* addr, std::size_t bytes) noexcept;
bool protect_flat_pages(std::uint8_t* addr, std::size_t bytes, unsigned permissions) noexcept;
void release_flat_arena(std::uint8_t* base, std::size_t bytes) noexcept;
void install_hw_fault_translator(std::uint8_t* arena_base) noexcept;
}
enum class FaultKind { memory, divide, unsupported, untranslated, budget, breakpoint, floating, fast_fail, privileged_instruction };
class GuestFault : public std::runtime_error {
public:
    FaultKind kind;
    std::uint32_t address;
    unsigned memory_access{};
    unsigned callback_depth{};
    std::uint32_t guest_pc{}, thread_id{};
    std::array<std::uint32_t,16> guest_return_addresses{};
    unsigned guest_frame_count{};
    std::optional<std::uint32_t> previous_guest_pc, callback_entry;
    std::uint64_t transfer_sequence{};
    std::string active_api;
    GuestFault(FaultKind k,std::uint32_t a,const std::string& message,unsigned access=0)
        :std::runtime_error(message+" at guest address "+std::to_string(a)),kind(k),address(a),memory_access(access){}
};
// Guest addresses never become native pointers. Reservations own sparse 4 KiB
// pages; commits/protection changes are validated before changing any page.
class Memory {
public:
    using U32=std::uint32_t;
    enum Permission : unsigned { Read=1, Write=2, Execute=4 };
    static constexpr std::size_t PAGE=4096;
    struct RegionInfo { U32 base; std::size_t size; };
    enum class PageState { free, reserved, committed };
    struct PageRange {
        std::uint64_t end;
        PageState state;
        U32 allocation_base{};
        unsigned allocation_permissions{}, permissions{};
    };
private:
    struct Page {
        std::unique_ptr<std::array<std::uint8_t,PAGE>> data;
        std::uint8_t* arena{};
        std::uint8_t* external{};
        unsigned permissions{};
        bool committed() const {return arena || external || bool(data);}
        bool owned() const {return arena || bool(data);}
        std::uint8_t* bytes() {return arena?arena:(external?external:data->data());}
        const std::uint8_t* bytes() const {return arena?arena:(external?external:data->data());}
    };
    struct Region { U32 base; std::size_t size; unsigned allocation_permissions; std::vector<Page> pages; };
    struct PageEntry {
        std::uint8_t* data{};
        U32 valid_bytes{};
        std::uint16_t permissions{};
        bool owned{};
    };
    static_assert(sizeof(PageEntry)==16);
    static constexpr std::size_t PAGE_COUNT=std::size_t{1}<<20;
    static constexpr std::size_t MAX_RESERVATION_SIZE = 512ull * 1024 * 1024;
    static constexpr std::size_t FLAT_ARENA_SIZE=std::size_t{0x100010000ull};
    static constexpr std::uint8_t FLAT_WRITABLE=0x10u;
    std::map<U32,Region> regions_;
    std::vector<PageEntry> page_table_{PAGE_COUNT};
    std::uint8_t* flat_arena_{};
    std::unique_ptr<std::uint8_t[]> flat_perms_owner_;
    std::uint8_t* flat_perms_{};
    static constexpr unsigned ARENA_RETIRING=1u<<31;
    std::atomic<unsigned> arena_readers_{};
    std::vector<U32> retired_arena_pages_;
    mutable std::recursive_mutex mutex_;
    bool single_threaded_{false};
    bool multithreaded_{false};
    bool lock_free_pages_{false};
    void reserve_arena_retirements(std::size_t count) {
        if(!multithreaded_ || !count)return;
        const auto needed=retired_arena_pages_.size()+count;
        if(needed>retired_arena_pages_.capacity())
            retired_arena_pages_.reserve(std::max(needed,retired_arena_pages_.capacity()*2));
    }

    void retire_arena_page(std::uint8_t* page) noexcept {
        if(!page)return;
        if(multithreaded_)retired_arena_pages_.push_back(U32(page-flat_arena_));
        else detail::decommit_flat_pages(page,PAGE);
    }

    void reclaim_arena_pages() noexcept {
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

    void publish_arena_retirements() noexcept {
        if(!retired_arena_pages_.empty() &&
           (arena_readers_.fetch_or(ARENA_RETIRING,std::memory_order_acq_rel)&~ARENA_RETIRING)==0)
            reclaim_arena_pages();
    }

    void try_reclaim_arena_pages() noexcept {
        std::unique_lock guard(mutex_,std::try_to_lock);
        if(guard && arena_readers_.load(std::memory_order_acquire)==ARENA_RETIRING)
            reclaim_arena_pages();
    }

    bool enter_arena() noexcept {
        auto state=arena_readers_.load(std::memory_order_relaxed);
        for(;;) {
            if(state&ARENA_RETIRING) {
                if(state==ARENA_RETIRING)try_reclaim_arena_pages();
                return false;
            }
            if(arena_readers_.compare_exchange_weak(state,state+1,std::memory_order_acq_rel,
                                                    std::memory_order_relaxed))
                return true;
        }
    }

    void leave_arena() noexcept {
        if(arena_readers_.fetch_sub(1,std::memory_order_acq_rel)==(ARENA_RETIRING|1u))
            try_reclaim_arena_pages();
    }

    void sync_page_table(const Region& r,std::size_t first,std::size_t last) {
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
    void clear_page_table(U32 base,std::size_t size) {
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
    static void bounds(U32 a,std::size_t n,unsigned access=0) {
        if(n>0x100000000ull || std::uint64_t(a)+n>0x100000000ull)
            throw GuestFault(FaultKind::memory,a,"guest range wraps",access);
    }
    Region& region(U32 a,unsigned access=0) {
        auto it=regions_.upper_bound(a);
        if(it!=regions_.begin()) {
            auto& r=std::prev(it)->second;
            if(std::uint64_t(a)-r.base<r.size)return r;
        }
        throw GuestFault(FaultKind::memory,a,"unmapped guest memory",access);
    }
    Region& one_region(U32 a,std::size_t n) {
        bounds(a,n);if(!n)throw GuestFault(FaultKind::memory,a,"empty page range");
        auto& r=region(a);
        if(n>r.size-std::size_t(a-r.base))throw GuestFault(FaultKind::memory,a,"range crosses a reservation");
        return r;
    }
    template<class F> void spans(U32 a,std::size_t n,F&& f,unsigned access=0) {
        bounds(a,n,access);
        std::size_t done=0;
        while(done<n) {
            const U32 p=a+U32(done);auto& r=region(p,access);const std::size_t off=p-r.base;
            auto& page=r.pages.at(off/PAGE);
            const auto len=std::min({n-done,PAGE-off%PAGE,r.size-off});
            f(page,off%PAGE,len,done,p);done+=len;
        }
    }
    void validate(U32 a,std::size_t n,unsigned access) {
        spans(a,n,[&](Page& p,std::size_t,std::size_t,std::size_t,U32 at){
            if(!p.committed())throw GuestFault(FaultKind::memory,at,"uncommitted guest memory",access);
            if((p.permissions&access)!=access)throw GuestFault(FaultKind::memory,at,"guest memory permission fault",access);
        },access);
    }
    std::span<const std::uint8_t> readable_chunk(U32 address,std::size_t maximum) {
        const auto& r=region(address,Read);
        const auto offset=std::size_t(address-r.base);
        const auto& page=r.pages.at(offset/PAGE);
        if(!page.committed())throw GuestFault(FaultKind::memory,address,"uncommitted guest memory",Read);
        if(!(page.permissions&Read))throw GuestFault(FaultKind::memory,address,"guest memory permission fault",Read);
        const auto length=std::min({maximum,PAGE-offset%PAGE,r.size-offset});
        return std::span(page.bytes()+offset%PAGE,length);
    }
    static void width_check(unsigned w) {
        if(w!=8 && w!=16 && w!=32)throw std::runtime_error("unsupported memory width");
    }
    static std::atomic<std::uint64_t>& local_exec_epoch_counter() noexcept {
        static std::atomic<std::uint64_t> counter{1};
        return counter;
    }

    // Generated DLLs can have separate copies of this header's static counter.
    // An executable-memory change must publish through the Memory owner's counter.
    std::atomic<std::uint64_t>& exec_epoch_counter_ = local_exec_epoch_counter();
    std::atomic<std::uint64_t> exec_epoch_{exec_epoch_counter_.fetch_add(1, std::memory_order_relaxed)};

    void bump_exec_epoch() noexcept {
        // A later ticket also carries the writes published by earlier tickets.
        const auto next = exec_epoch_counter_.fetch_add(1, std::memory_order_acq_rel);
        auto current = exec_epoch_.load(std::memory_order_relaxed);
        while (current < next &&
               !exec_epoch_.compare_exchange_weak(current, next, std::memory_order_release,
                                                  std::memory_order_relaxed)) {
        }
    }
    bool verify_code_slow(U32 base,std::span<const std::uint8_t> expected,bool* cacheable) {
        auto guard=lock();
        const std::size_t n=expected.size();
        if(n && n<=PAGE) {
            const std::size_t off=base&(PAGE-1);
            const auto& entry=page_table_[base>>12];
            if(entry.data && (entry.permissions&Execute) && off+n<=entry.valid_bytes) {
                const bool ok=std::memcmp(entry.data+off,expected.data(),n)==0;
                if(cacheable)*cacheable=ok && entry.owned && !(entry.permissions&Write);
                return ok;
            }
        }
        std::array<std::uint8_t,15> actual{};
        validate(base,n,Execute);
        bool all_cacheable=true;
        spans(base,n,[&](Page& p,std::size_t off,std::size_t len,std::size_t done,U32){
            if(!p.owned() || (p.permissions&Write))all_cacheable=false;
            std::copy_n(p.bytes()+off,len,actual.data()+done);
        });
        const bool ok=std::memcmp(actual.data(),expected.data(),n)==0;
        if(cacheable)*cacheable=ok && all_cacheable;
        return ok;
    }
    static U32 load_atomic_bytes(std::uint8_t* address,unsigned w) {
        const auto offset=reinterpret_cast<std::uintptr_t>(address);
        if(w==32 && (offset&3u)==0)
            return std::atomic_ref<U32>(*reinterpret_cast<U32*>(address)).load(std::memory_order_relaxed);
        if(w==16 && (offset&1u)==0)
            return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(address)).load(std::memory_order_relaxed);
        U32 value=0;
        for(unsigned n=0;n<w/8;++n)
            value|=U32(std::atomic_ref<std::uint8_t>(address[n]).load(std::memory_order_relaxed))<<(8u*n);
        return value;
    }

    static void store_atomic_bytes(std::uint8_t* address,U32 value,unsigned w) {
        const auto offset=reinterpret_cast<std::uintptr_t>(address);
        if(w==32 && (offset&3u)==0) {
            std::atomic_ref<U32>(*reinterpret_cast<U32*>(address)).store(value,std::memory_order_relaxed);
        } else if(w==16 && (offset&1u)==0) {
            std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(address))
                .store(std::uint16_t(value),std::memory_order_relaxed);
        } else {
            for(unsigned n=0;n<w/8;++n)
                std::atomic_ref<std::uint8_t>(address[n]).store(std::uint8_t(value>>(8u*n)),std::memory_order_relaxed);
        }
    }

    U32 load_slow(U32 a,unsigned w) {
        auto guard=lock();width_check(w);
        const unsigned bytes=w>>3;
        const std::size_t off=a&(PAGE-1);
        const auto& entry=page_table_[a>>12];
        if(entry.data && (entry.permissions&Read) && off+bytes<=entry.valid_bytes) {
            if(multithreaded_ && flat_arena_ && entry.data+off==flat_arena_+a)
                return load_atomic_bytes(entry.data+off,w);
            U32 v=0;
            std::memcpy(&v,entry.data+off,bytes);
            return v;
        }
        validate(a,bytes,Read);
        U32 v=0;spans(a,bytes,[&](Page& p,std::size_t o,std::size_t n,std::size_t done,U32){for(std::size_t i=0;i<n;++i)v|=U32(p.bytes()[o+i])<<unsigned(8*(done+i));});return v;
    }
    void store_slow(U32 a,U32 v,unsigned w) {
        auto guard=lock();width_check(w);
        const unsigned bytes=w>>3;
        const std::size_t off=a&(PAGE-1);
        const auto& entry=page_table_[a>>12];
        if(entry.data && (entry.permissions&Write) && off+bytes<=entry.valid_bytes) {
            if(entry.permissions&Execute)bump_exec_epoch();
            if(multithreaded_ && flat_arena_ && entry.data+off==flat_arena_+a)
                store_atomic_bytes(entry.data+off,v,w);
            else
                std::memcpy(entry.data+off,&v,bytes);
            return;
        }
        validate(a,bytes,Write);
        bool touched_exec=false;
        spans(a,bytes,[&](Page& p,std::size_t o,std::size_t n,std::size_t done,U32){
            if(p.permissions&Execute)touched_exec=true;
            for(std::size_t i=0;i<n;++i)p.bytes()[o+i]=std::uint8_t(v>>unsigned(8*(done+i)));
        });
        if(touched_exec)bump_exec_epoch();
    }
public:
    Memory() = default;
    ~Memory() {
        if(flat_arena_)detail::release_flat_arena(flat_arena_,FLAT_ARENA_SIZE);
    }
    Memory(const Memory&) = delete;
    Memory& operator=(const Memory&) = delete;
    bool enable_flat_arena() {
        auto guard=lock();
        if(flat_arena_)return true;
        if(!regions_.empty())return false;
        auto* arena=detail::reserve_flat_arena(FLAT_ARENA_SIZE);
        if(!arena)return false;
        flat_perms_owner_=std::make_unique<std::uint8_t[]>(PAGE_COUNT);
        flat_perms_=flat_perms_owner_.get();
        flat_arena_=arena;
        return true;
    }
    bool has_flat_arena() const noexcept { return flat_arena_!=nullptr; }
    U32 find_free_region(U32 min_base,U32 max_end,U32 length,U32 align=65536u) {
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
    // A thread-local view keeps arena backing alive. Its address is valid
    // only within the view's scope, after checking the guest permissions.
    class FlatArenaView {
    public:
        FlatArenaView(const FlatArenaView&)=delete;
        FlatArenaView& operator=(const FlatArenaView&)=delete;
        ~FlatArenaView() {
            if(owns_pin_) {
                if(next_)next_->previous_=previous_;
                else current_=previous_;
                if(previous_)previous_->next_=next_;
                memory_.leave_arena();
            }
        }
        std::uint8_t* data() const noexcept { return base_; }

    private:
        friend class Memory;
        explicit FlatArenaView(Memory& memory,bool borrow) noexcept : memory_(memory) {
            if(!memory.flat_arena_)return;
            if(memory.multithreaded_ && !(borrow && current_ && &current_->memory_==&memory)) {
                if(!memory.enter_arena())return;
                previous_=current_;
                if(previous_)previous_->next_=this;
                current_=this;
                owns_pin_=true;
            }
            base_=memory.flat_arena_;
        }
        static inline thread_local FlatArenaView* current_{};
        Memory& memory_;
        FlatArenaView* previous_{};
        FlatArenaView* next_{};
        std::uint8_t* base_{};
        bool owns_pin_{};
    };

    FlatArenaView pin_flat_arena() noexcept { return FlatArenaView(*this,false); }

private:
    // Internal operations can borrow an outer view because they finish
    // synchronously on the same thread.
    FlatArenaView pin_flat_operation() noexcept { return FlatArenaView(*this,true); }

public:
    void save_snapshot(std::ostream& out);
    void save_snapshot(const std::filesystem::path& path);
    void load_snapshot(std::istream& in);
    struct SnapshotRegion {
        U32 base, size, allocation_permissions, committed_count;
    };
    // Enclosing formats can validate references and their footer before mapping changes.
    void load_snapshot(std::istream& in,
                       const std::function<void(std::span<const SnapshotRegion>)>& validate);
    void load_snapshot(const std::filesystem::path& path);
    struct Guard {
        std::recursive_mutex* m{};
        explicit Guard(std::recursive_mutex* mutex) noexcept : m(mutex) { if(m)m->lock(); }
        Guard(Guard&& other) noexcept : m(std::exchange(other.m,nullptr)) {}
        Guard& operator=(const Guard&) = delete;
        ~Guard() { if(m)m->unlock(); }
        std::recursive_mutex* mutex() const noexcept { return m; }
        bool owns_lock() const noexcept { return m!=nullptr; }
    };
    void set_single_threaded(bool enabled) noexcept { single_threaded_=enabled; lock_free_pages_=single_threaded_ || multithreaded_; bump_exec_epoch(); }
    void set_multithreaded(bool enabled) noexcept { multithreaded_=enabled; lock_free_pages_=single_threaded_ || multithreaded_; bump_exec_epoch(); }
    bool is_single_threaded() const noexcept { return single_threaded_; }
    bool is_multithreaded() const noexcept { return multithreaded_; }
    bool is_fast_page_table() const noexcept { return lock_free_pages_; }
    std::uint64_t exec_epoch() const noexcept { return exec_epoch_.load(std::memory_order_acquire); }
    const void* exec_epoch_domain() const noexcept { return &exec_epoch_counter_; }
    Guard lock() { return Guard(single_threaded_?nullptr:&mutex_); }
    bool available(U32 base,std::size_t size) {
        auto guard=lock();bounds(base,size);if(!size)return false;
        auto it=regions_.lower_bound(base);
        if(it!=regions_.end() && it->first<std::uint64_t(base)+size)return false;
        if(it!=regions_.begin()){const auto& p=std::prev(it)->second;if(std::uint64_t(p.base)+p.size>base)return false;}
        return true;
    }
    void reserve(U32 base,std::size_t size,unsigned allocation_permissions=0) {
        auto guard=lock();
        if(!size || size>MAX_RESERVATION_SIZE || !available(base,size))throw GuestFault(FaultKind::memory,base,"invalid or overlapping reservation");
        regions_.emplace(base,Region{base,size,allocation_permissions,std::vector<Page>((size+PAGE-1)/PAGE)});
    }
    void commit(U32 base,std::size_t size,unsigned permissions) {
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
                if(!detail::commit_flat_pages(addr,PAGE)) {
                    for(const auto idx:newly_committed)
                        retire_arena_page(flat_arena_+std::size_t(r.base)+idx*PAGE);
                    publish_arena_retirements();
                    throw std::bad_alloc();
                }
                newly_committed.push_back(i);
            }
            for(const auto i:newly_committed) {
                auto* addr=flat_arena_+std::size_t(r.base)+i*PAGE;
                std::memset(addr,0,PAGE);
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
    void map(U32 base,std::size_t size,unsigned permissions) {
        auto guard=lock();reserve(base,size,permissions);
        try{commit(base,size,permissions);}catch(...){regions_.erase(base);throw;}
    }
    // The owner must release this guest reservation before freeing the backing.
    // Reserve the exact byte length so the last page cannot reach past the buffer.
    void map_external(U32 base,std::span<std::uint8_t> bytes,unsigned permissions) {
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
    void release(U32 base) {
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
    void decommit(U32 base,std::size_t size) {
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
    unsigned protect(U32 base,std::size_t size,unsigned permissions) {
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
    RegionInfo allocation(U32 at) {auto guard=lock();const auto& r=region(at);return {r.base,r.size};}
    PageRange query(U32 at) const {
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
    unsigned permissions(U32 at) {auto guard=lock();auto& r=region(at);auto& p=r.pages[(at-r.base)/PAGE];if(!p.committed())throw GuestFault(FaultKind::memory,at,"uncommitted guest memory");return p.permissions;}
    std::vector<RegionInfo> regions() {auto guard=lock();std::vector<RegionInfo> v;for(const auto& [a,r]:regions_)v.push_back({a,r.size});return v;}
    void check(U32 base,std::size_t size,unsigned access) {
        auto guard=lock();
        if(size && size<=PAGE) {
            const std::size_t off=base&(PAGE-1);
            const auto& entry=page_table_[base>>12];
            if(entry.data && (entry.permissions&access)==access && off+size<=entry.valid_bytes)return;
        }
        validate(base,size,access);
    }
    void initialize(U32 base,std::span<const std::uint8_t> bytes) {
        auto guard=lock();validate(base,bytes.size(),0);
        bool touched_exec=false;
        spans(base,bytes.size(),[&](Page& p,std::size_t off,std::size_t n,std::size_t done,U32){
            if(p.permissions&Execute)touched_exec=true;
            const bool need_rw=!multithreaded_ && p.arena && !(p.permissions&Write);
            if(need_rw)(void)detail::protect_flat_pages(p.arena,PAGE,Read|Write);
            std::copy_n(bytes.data()+done,n,p.bytes()+off);
            if(need_rw)(void)detail::protect_flat_pages(p.arena,PAGE,p.permissions);
        });
        if(touched_exec)bump_exec_epoch();
    }
    void copy_in(U32 base,std::span<const std::uint8_t> bytes) {
        const std::size_t n=bytes.size();
        if(const auto arena=pin_flat_operation(); arena.data() && lock_free_pages_ && n && n<=PAGE) [[likely]] {
            const std::size_t off=base&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[base>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[base>>12]).load(std::memory_order_acquire);
            if((perm&FLAT_WRITABLE) && off+n<=PAGE) [[likely]] {
                std::memcpy(arena.data()+base,bytes.data(),n);
                return;
            }
        }
        auto guard=lock();
        if(n && n<=PAGE) {
            const std::size_t off=base&(PAGE-1);
            const auto& entry=page_table_[base>>12];
            if(entry.data && (entry.permissions&Write) && off+n<=entry.valid_bytes) {
                if(entry.permissions&Execute)bump_exec_epoch();
                std::memcpy(entry.data+off,bytes.data(),n);
                return;
            }
        }
        validate(base,n,Write);initialize(base,bytes);
    }
    void copy_out(U32 base,std::span<std::uint8_t> bytes) {
        const std::size_t n=bytes.size();
        if(const auto arena=pin_flat_operation(); arena.data() && lock_free_pages_ && n && n<=PAGE) [[likely]] {
            const std::size_t off=base&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[base>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[base>>12]).load(std::memory_order_acquire);
            if((perm&Read) && off+n<=PAGE) [[likely]] {
                std::memcpy(bytes.data(),arena.data()+base,n);
                return;
            }
        }
        auto guard=lock();
        if(n && n<=PAGE) {
            const std::size_t off=base&(PAGE-1);
            const auto& entry=page_table_[base>>12];
            if(entry.data && (entry.permissions&Read) && off+n<=entry.valid_bytes) {
                std::memcpy(bytes.data(),entry.data+off,n);
                return;
            }
        }
        validate(base,n,Read);
        spans(base,n,[&](Page& p,std::size_t off,std::size_t len,std::size_t done,U32){std::copy_n(p.bytes()+off,len,bytes.data()+done);});
    }
    void fill(U32 destination,std::size_t count,std::uint8_t value) {
        if(const auto arena=pin_flat_operation(); arena.data() && lock_free_pages_ && count && count<=PAGE) [[likely]] {
            const std::size_t off=destination&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[destination>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[destination>>12]).load(std::memory_order_acquire);
            if((perm&FLAT_WRITABLE) && off+count<=PAGE) [[likely]] {
                std::memset(arena.data()+destination,value,count);
                return;
            }
        }
        auto guard=lock();
        if(count && count<=PAGE) {
            const std::size_t off=destination&(PAGE-1);
            const auto& entry=page_table_[destination>>12];
            if(entry.data && (entry.permissions&Write) && off+count<=entry.valid_bytes) {
                if(entry.permissions&Execute)bump_exec_epoch();
                std::memset(entry.data+off,value,count);
                return;
            }
        }
        validate(destination,count,Write);
        bool touched_exec=false;
        spans(destination,count,[&](Page& page,std::size_t off,std::size_t n,std::size_t,U32){
            if(page.permissions&Execute)touched_exec=true;
            std::fill_n(page.bytes()+off,n,value);
        });
        if(touched_exec)bump_exec_epoch();
    }
    // A failed probe leaves guest memory untouched so callers can use the
    // original access order and preserve the exact fault and restart state.
    bool try_copy_disjoint_owned_pages(U32 destination,U32 source,std::size_t count) {
        if(!count || count>PAGE ||
           (std::uint64_t(source)+count>destination && std::uint64_t(destination)+count>source))return false;
        auto guard=lock();
        bool dest_exec=false;
        const auto owned_bytes=[&](U32 address,unsigned permission,bool* is_exec=nullptr)->std::uint8_t* {
            const std::size_t off=address&(PAGE-1);
            const auto& entry=page_table_[address>>12];
            if(entry.data && entry.owned && (entry.permissions&permission) && off+count<=entry.valid_bytes) {
                if(is_exec)*is_exec=(entry.permissions&Execute)!=0;
                return entry.data+off;
            }
            const auto next=regions_.upper_bound(address);
            if(next==regions_.begin())return nullptr;
            auto& allocation=std::prev(next)->second;
            const auto offset=std::size_t(address-allocation.base);
            if(offset>=allocation.size || count>allocation.size-offset || count>PAGE-offset%PAGE)
                return nullptr;
            auto& page=allocation.pages[offset/PAGE];
            if(!page.owned() || !(page.permissions&permission))return nullptr;
            if(is_exec)*is_exec=(page.permissions&Execute)!=0;
            return page.bytes()+offset%PAGE;
        };
        const auto* from=owned_bytes(source,Read);
        if(!from)return false;
        auto* to=owned_bytes(destination,Write,&dest_exec);
        if(!to)return false;
        if(dest_exec)bump_exec_epoch();
        std::memcpy(to,from,count);
        return true;
    }
    void move_bytes(U32 destination,U32 source,std::size_t count) {
        auto guard=lock();validate(source,count,Read);validate(destination,count,Write);
        if(destination==source || !count)return;
        // A tail-first copy preserves unread source bytes in overlapping moves.
        const bool backwards=destination>source && std::uint64_t(destination)-source<count;
        std::array<std::uint8_t,PAGE> buffer;
        for(std::size_t copied=0;copied<count;) {
            const auto size=std::min(buffer.size(),count-copied);
            const auto offset=U32(backwards?count-copied-size:copied);
            auto bytes=std::span(buffer).first(size);
            copy_out(source+offset,bytes);
            copy_in(destination+offset,bytes);
            copied+=size;
        }
    }
    int compare_bytes(U32 left,U32 right,std::size_t count) {
        auto guard=lock();bounds(left,count);bounds(right,count);
        for(std::size_t compared=0;compared<count;) {
            const auto first=readable_chunk(left+U32(compared),count-compared);
            const auto second=readable_chunk(right+U32(compared),count-compared);
            const auto mismatch=std::mismatch(first.begin(),first.end(),second.begin(),second.end());
            if(mismatch.first!=first.end() && mismatch.second!=second.end())return int(*mismatch.first)-int(*mismatch.second);
            compared+=std::min(first.size(),second.size());
        }
        return 0;
    }
    U32 c_string_length(U32 address, std::size_t count = std::numeric_limits<std::size_t>::max()) {
        auto guard=lock();
        std::size_t length=0;
        while(length<count) {
            bounds(address,length+1);
            const auto bytes=readable_chunk(address+U32(length),count-length);
            const auto end=std::find(bytes.begin(),bytes.end(),std::uint8_t{});
            if(end!=bytes.end())return U32(length+std::size_t(end-bytes.begin()));
            length+=bytes.size();
        }
        return U32(length);
    }
    void copy_c_string(U32 destination, U32 source, bool append,
                       std::size_t count = std::numeric_limits<std::size_t>::max()) {
        auto guard = lock();
        if (append) destination += c_string_length(destination);
        const auto length = c_string_length(source, count);
        validate(destination, std::size_t(length) + 1, Write);
        move_bytes(destination, source, length);
        store(destination + length, 0, 8);
    }
    void copy_c_string_padded(U32 destination, U32 source, U32 count) {
        auto guard = lock();
        const auto length = c_string_length(source, count);
        validate(destination, count, Write);
        move_bytes(destination, source, length);
        if (length < count) fill(destination + length, count - length, 0);
    }
    int compare_c_strings(U32 left, U32 right, std::size_t count = std::size_t{1} << 32) {
        auto guard = lock();
        for (std::size_t offset = 0; offset < count;) {
            bounds(left, offset + 1);
            bounds(right, offset + 1);
            const auto first = readable_chunk(left + U32(offset), count - offset);
            const auto second = readable_chunk(right + U32(offset), count - offset);
            const auto length = std::min(first.size(), second.size());
            for (std::size_t index = 0; index < length; ++index) {
                if (first[index] != second[index]) return first[index] < second[index] ? -1 : 1;
                if (first[index] == 0) return 0;
            }
            offset += length;
        }
        return 0;
    }
    U32 find_c_string_byte(U32 address, std::uint8_t needle, bool find_last) {
        auto guard = lock();
        U32 last_match = 0;
        for (std::size_t offset = 0;;) {
            bounds(address, offset + 1);
            const auto bytes = readable_chunk(address + U32(offset), PAGE);
            for (std::size_t index = 0; index < bytes.size(); ++index) {
                const auto value = bytes[index];
                if (value == needle) {
                    last_match = address + U32(offset + index);
                    if (!find_last) return last_match;
                }
                if (value == 0) return last_match;
            }
            offset += bytes.size();
        }
    }
    void fetch(U32 base,std::span<std::uint8_t> bytes) {
        auto guard=lock();
        const std::size_t n=bytes.size();
        if(n && n<=PAGE) {
            const std::size_t off=base&(PAGE-1);
            const auto& entry=page_table_[base>>12];
            if(entry.data && (entry.permissions&Execute) && off+n<=entry.valid_bytes) {
                std::memcpy(bytes.data(),entry.data+off,n);
                return;
            }
        }
        validate(base,n,Execute);
        spans(base,n,[&](Page& p,std::size_t off,std::size_t len,std::size_t done,U32){std::copy_n(p.bytes()+off,len,bytes.data()+done);});
    }
    bool verify_code(U32 base,std::span<const std::uint8_t> expected,bool* cacheable=nullptr) {
        const auto size=expected.size();
        const auto offset=base&(PAGE-1);
        if(size && size<=PAGE-offset) {
            if(single_threaded_) {
                const auto& entry=page_table_[base>>12];
                if(entry.data && (entry.permissions&Execute) && offset+size<=entry.valid_bytes) {
                    const bool ok=std::memcmp(entry.data+offset,expected.data(),size)==0;
                    if(cacheable)*cacheable=ok && entry.owned && !(entry.permissions&Write);
                    return ok;
                }
            } else if(const auto arena=pin_flat_operation(); multithreaded_ && arena.data()) {
                const auto perm=std::atomic_ref<std::uint8_t>(flat_perms_[base>>12]).load(std::memory_order_acquire);
                if((perm&(Execute|Write))==Execute) {
                    const bool ok=std::memcmp(arena.data()+base,expected.data(),size)==0;
                    if(cacheable)*cacheable=ok;
                    return ok;
                }
            }
        }
        return verify_code_slow(base,expected,cacheable);
    }
    U32 load(U32 a,unsigned w) {
        if(const auto arena=pin_flat_operation(); arena.data() && lock_free_pages_) [[likely]] {
            const unsigned bytes=w>>3;
            const std::size_t off=a&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[a>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[a>>12]).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && (perm&Read) && off+bytes<=PAGE) [[likely]] {
                if(single_threaded_) {
                    if(w==32){U32 v;std::memcpy(&v,arena.data()+a,4);return v;}
                    if(w==16){std::uint16_t v;std::memcpy(&v,arena.data()+a,2);return v;}
                    return arena.data()[a];
                }
                return load_atomic_bytes(arena.data()+a,w);
            }
        }
        if(single_threaded_) {
            const auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            if((w==32 || w==16 || w==8) && entry.data && (entry.permissions&Read) && off+bytes<=entry.valid_bytes) {
                if(w==32){U32 v;std::memcpy(&v,entry.data+off,4);return v;}
                if(w==16){std::uint16_t v;std::memcpy(&v,entry.data+off,2);return v;}
                return entry.data[off];
            }
        }
        return load_slow(a,w);
    }
    void store(U32 a,U32 v,unsigned w) {
        if(const auto arena=pin_flat_operation(); arena.data() && lock_free_pages_) [[likely]] {
            const unsigned bytes=w>>3;
            const std::size_t off=a&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[a>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[a>>12]).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && (perm&FLAT_WRITABLE) && off+bytes<=PAGE) [[likely]] {
                if(single_threaded_) {
                    if(w==32){std::memcpy(arena.data()+a,&v,4);return;}
                    if(w==16){const auto v16=std::uint16_t(v);std::memcpy(arena.data()+a,&v16,2);return;}
                    arena.data()[a]=std::uint8_t(v);
                    return;
                }
                store_atomic_bytes(arena.data()+a,v,w);
                return;
            }
        }
        if(single_threaded_) {
            const auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            if((w==32 || w==16 || w==8) && entry.data && (entry.permissions&Write) && off+bytes<=entry.valid_bytes) {
                if(entry.permissions&Execute)bump_exec_epoch();
                if(w==32){std::memcpy(entry.data+off,&v,4);return;}
                if(w==16){const auto v16=std::uint16_t(v);std::memcpy(entry.data+off,&v16,2);return;}
                entry.data[off]=std::uint8_t(v);
                return;
            }
        }
        store_slow(a,v,w);
    }
private:
    struct FlatAtomicAccess {
        explicit FlatAtomicAccess(Memory& memory)
            : arena(memory.pin_flat_operation()),
              lock(memory.multithreaded_ && memory.flat_arena_ && !arena.data()?&memory.mutex_:nullptr),
              base(arena.data()?arena.data():(lock.owns_lock()?memory.flat_arena_:nullptr)) {}
        FlatArenaView arena;
        Guard lock;
        std::uint8_t* base;
    };

    std::uint8_t* flat_atomic_address(std::uint8_t* base,U32 address,unsigned bytes) {
        if(!multithreaded_ || !base || (address&(bytes-1)))return nullptr;
        const auto perm=std::atomic_ref<std::uint8_t>(flat_perms_[address>>12]).load(std::memory_order_acquire);
        if((perm&(Read|Write))!=(Read|Write))return nullptr;
        if(perm&Execute)bump_exec_epoch();
        return base+address;
    }

    template<class T,class F>
    static T update_atomic(T& cell,F& fn) {
        auto ref=std::atomic_ref<T>(cell);
        auto current=ref.load(std::memory_order_relaxed);
        for(;;) {
            const auto next=T(fn(current));
            if(ref.compare_exchange_weak(current,next,std::memory_order_acq_rel,std::memory_order_acquire))
                return current;
        }
    }

public:
    U32 atomic_xchg(U32 a,unsigned w,U32 desired) {
        const FlatAtomicAccess arena(*this);
        if(auto* ptr=(w==32 || w==16 || w==8)?flat_atomic_address(arena.base,a,w>>3):nullptr) {
            if(w==32)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr)).exchange(desired,std::memory_order_acq_rel);
            if(w==16)return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr)).exchange(std::uint16_t(desired),std::memory_order_acq_rel);
            if(w==8)return std::atomic_ref<std::uint8_t>(*ptr).exchange(std::uint8_t(desired),std::memory_order_acq_rel);
        }
        auto guard=lock();
        const U32 old=load(a,w);
        store(a,desired,w);
        return old;
    }
    bool atomic_cmpxchg(U32 a,unsigned w,U32& expected,U32 desired) {
        const FlatAtomicAccess arena(*this);
        if(auto* ptr=(w==32 || w==16 || w==8)?flat_atomic_address(arena.base,a,w>>3):nullptr) {
            if(w==32)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr)).compare_exchange_strong(expected,desired,std::memory_order_acq_rel,std::memory_order_acquire);
            if(w==16){std::uint16_t exp=std::uint16_t(expected);const bool ok=std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr)).compare_exchange_strong(exp,std::uint16_t(desired),std::memory_order_acq_rel,std::memory_order_acquire);expected=exp;return ok;}
            if(w==8){std::uint8_t exp=std::uint8_t(expected);const bool ok=std::atomic_ref<std::uint8_t>(*ptr).compare_exchange_strong(exp,std::uint8_t(desired),std::memory_order_acq_rel,std::memory_order_acquire);expected=exp;return ok;}
        }
        auto guard=lock();
        const U32 cur=load(a,w);
        if(cur==expected){store(a,desired,w);return true;}
        store(a,cur,w);
        expected=cur;
        return false;
    }
    bool atomic_cmpxchg64(U32 a,std::uint64_t& expected,std::uint64_t desired) {
        const FlatAtomicAccess arena(*this);
        if(auto* ptr=flat_atomic_address(arena.base,a,8)) {
            return std::atomic_ref<std::uint64_t>(*reinterpret_cast<std::uint64_t*>(ptr)).compare_exchange_strong(expected,desired,std::memory_order_acq_rel,std::memory_order_acquire);
        }
        auto guard=lock();
        check(a,8,Read|Write);
        const std::uint64_t cur=std::uint64_t(load(a,32))|(std::uint64_t(load(a+4,32))<<32);
        if(cur==expected) {
            store(a,U32(desired),32);
            store(a+4,U32(desired>>32),32);
            return true;
        }
        store(a,U32(cur),32);
        store(a+4,U32(cur>>32),32);
        expected=cur;
        return false;
    }
    template<class F>
    U32 atomic_rmw(U32 a,unsigned w,F&& fn) {
        const FlatAtomicAccess arena(*this);
        if(auto* ptr=(w==32 || w==16 || w==8)?flat_atomic_address(arena.base,a,w>>3):nullptr) {
            if(w==32)return update_atomic(*reinterpret_cast<U32*>(ptr),fn);
            if(w==16)return update_atomic(*reinterpret_cast<std::uint16_t*>(ptr),fn);
            if(w==8)return update_atomic(*ptr,fn);
        }
        auto guard=lock();
        const U32 old=load(a,w);
        const U32 next=fn(old);
        store(a,next,w);
        return old;
    }
    bool flat_range_readable(U32 addr,U32 len) const noexcept {
        if(!flat_arena_ || !flat_perms_ || !len)return flat_arena_ && flat_perms_ && !len;
        if(std::uint64_t(addr)+len>0x100000000ull)return false;
        for(U32 p=addr>>12, end=(addr+len-1)>>12; p<=end; ++p)
            if(!(std::atomic_ref<std::uint8_t>(flat_perms_[p]).load(std::memory_order_acquire)&Read))return false;
        return true;
    }
    bool flat_range_writable(U32 addr,U32 len) const noexcept {
        if(!flat_arena_ || !flat_perms_ || !len)return flat_arena_ && flat_perms_ && !len;
        if(std::uint64_t(addr)+len>0x100000000ull)return false;
        for(U32 p=addr>>12, end=(addr+len-1)>>12; p<=end; ++p)
            if(!(std::atomic_ref<std::uint8_t>(flat_perms_[p]).load(std::memory_order_acquire)&FLAT_WRITABLE))return false;
        return true;
    }
    friend struct FlatMem;
};

// Local hoisted view of Memory's 4 GiB flat arena for lifted page slices.
// Keeps base and perms in host registers across in-page goto loops, removing
// per-instruction lock_free_pages_/single_threaded_ branches.
struct FlatMem {
    Memory& m;
    Memory::FlatArenaView arena;
    std::uint8_t* base;
    std::uint8_t* perms;
    explicit FlatMem(Memory& mem) noexcept
        : m(mem),
          arena(mem.pin_flat_arena()),
          base(mem.is_fast_page_table() ? arena.data() : nullptr),
          perms(mem.flat_perms_) {
#ifdef WIN2WIN_HW_FAULT_MEM
        if(base && !m.is_multithreaded())detail::install_hw_fault_translator(base);
#endif
    }
    Memory::U32 load(Memory::U32 a,unsigned w) const {
        if(base) [[likely]] {
#ifdef WIN2WIN_HW_FAULT_MEM
            if(!m.is_multithreaded()) {
                if(w==32) {
                    if((a&3u)==0) [[likely]] return std::atomic_ref<Memory::U32>(*reinterpret_cast<Memory::U32*>(base+a)).load(std::memory_order_relaxed);
                    Memory::U32 v;std::memcpy(&v,base+a,4);return v;
                }
                if(w==16) {
                    if((a&1u)==0) [[likely]] return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(base+a)).load(std::memory_order_relaxed);
                    std::uint16_t v;std::memcpy(&v,base+a,2);return v;
                }
                return std::atomic_ref<std::uint8_t>(base[a]).load(std::memory_order_relaxed);
            }
#endif
            const unsigned bytes=w>>3;
            const std::uint8_t perm=std::atomic_ref<std::uint8_t>(perms[a>>12]).load(std::memory_order_acquire);
            if((perm&Memory::Read) && ((a&(Memory::PAGE-1))+bytes<=Memory::PAGE)) [[likely]] {
                if(w==32) {
                    if((a&3u)==0) [[likely]] return std::atomic_ref<Memory::U32>(*reinterpret_cast<Memory::U32*>(base+a)).load(std::memory_order_relaxed);
                    Memory::U32 v;std::memcpy(&v,base+a,4);return v;
                }
                if(w==16) {
                    if((a&1u)==0) [[likely]] return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(base+a)).load(std::memory_order_relaxed);
                    std::uint16_t v;std::memcpy(&v,base+a,2);return v;
                }
                return std::atomic_ref<std::uint8_t>(base[a]).load(std::memory_order_relaxed);
            }
        }
        return m.load(a,w);
    }
    void store(Memory::U32 a,Memory::U32 v,unsigned w) const {
        if(base) [[likely]] {
            const unsigned bytes=w>>3;
#ifdef WIN2WIN_HW_FAULT_MEM
            if(!m.is_multithreaded()) {
                const std::uint8_t perm=std::atomic_ref<std::uint8_t>(perms[a>>12]).load(std::memory_order_relaxed);
                if(!(perm&Memory::Execute)) [[likely]] {
                    if(w==32) {
                        if((a&3u)==0) [[likely]] { std::atomic_ref<Memory::U32>(*reinterpret_cast<Memory::U32*>(base+a)).store(v,std::memory_order_relaxed); return; }
                        std::memcpy(base+a,&v,4);return;
                    }
                    if(w==16) {
                        if((a&1u)==0) [[likely]] { std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(base+a)).store(std::uint16_t(v),std::memory_order_relaxed); return; }
                        const auto v16=std::uint16_t(v);std::memcpy(base+a,&v16,2);return;
                    }
                    std::atomic_ref<std::uint8_t>(base[a]).store(std::uint8_t(v),std::memory_order_relaxed);
                    return;
                }
                (void)bytes;
            }
#endif
            const std::uint8_t perm=std::atomic_ref<std::uint8_t>(perms[a>>12]).load(std::memory_order_acquire);
            if((perm&Memory::FLAT_WRITABLE) && ((a&(Memory::PAGE-1))+bytes<=Memory::PAGE)) [[likely]] {
                if(w==32) {
                    if((a&3u)==0) [[likely]] { std::atomic_ref<Memory::U32>(*reinterpret_cast<Memory::U32*>(base+a)).store(v,std::memory_order_relaxed); return; }
                    std::memcpy(base+a,&v,4);return;
                }
                if(w==16) {
                    if((a&1u)==0) [[likely]] { std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(base+a)).store(std::uint16_t(v),std::memory_order_relaxed); return; }
                    const auto v16=std::uint16_t(v);std::memcpy(base+a,&v16,2);return;
                }
                std::atomic_ref<std::uint8_t>(base[a]).store(std::uint8_t(v),std::memory_order_relaxed);
                return;
            }
        }
        m.store(a,v,w);
    }

    template<unsigned Width>
    Memory::U32 atomic_xchg(Memory::U32 address,Memory::U32 desired) const {
        if(auto* cell=atomic_cell<Width>(address)) {
            using T=AtomicWord<Width>;
            return std::atomic_ref<T>(*cell).exchange(T(desired),std::memory_order_acq_rel);
        }
        return m.atomic_xchg(address,Width,desired);
    }

    template<unsigned Width>
    bool atomic_cmpxchg(Memory::U32 address,Memory::U32& expected,Memory::U32 desired) const {
        if(auto* cell=atomic_cell<Width>(address)) {
            using T=AtomicWord<Width>;
            auto actual=T(expected);
            const bool result=std::atomic_ref<T>(*cell).compare_exchange_strong(
                actual,T(desired),std::memory_order_acq_rel,std::memory_order_acquire);
            expected=actual;
            return result;
        }
        return m.atomic_cmpxchg(address,Width,expected,desired);
    }

    bool atomic_cmpxchg64(Memory::U32 address,std::uint64_t& expected,std::uint64_t desired) const {
        if(auto* cell=atomic_cell<64>(address)) {
            return std::atomic_ref<std::uint64_t>(*cell).compare_exchange_strong(
                expected,desired,std::memory_order_acq_rel,std::memory_order_acquire);
        }
        return m.atomic_cmpxchg64(address,expected,desired);
    }

    template<unsigned Width,class F>
    Memory::U32 atomic_rmw(Memory::U32 address,F&& fn) const {
        if(auto* cell=atomic_cell<Width>(address))return Memory::update_atomic(*cell,fn);
        return m.atomic_rmw(address,Width,fn);
    }

private:
    template<unsigned Width>
    using AtomicWord=std::conditional_t<Width==8,std::uint8_t,std::conditional_t<Width==16,std::uint16_t,
                     std::conditional_t<Width==32,Memory::U32,std::uint64_t>>>;

    template<unsigned Width>
    AtomicWord<Width>* atomic_cell(Memory::U32 address) const {
        static_assert(Width==8 || Width==16 || Width==32 || Width==64);
        // This FlatMem already pins the arena for the generated slice.
        return reinterpret_cast<AtomicWord<Width>*>(m.flat_atomic_address(base,address,Width/8));
    }
};
}
