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
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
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
    static constexpr std::size_t FLAT_ARENA_SIZE=std::size_t{0x100010000ull};
    static constexpr std::uint8_t FLAT_WRITABLE=0x10u;
    std::map<U32,Region> regions_;
    std::vector<PageEntry> page_table_{PAGE_COUNT};
    std::uint8_t* flat_arena_{};
    std::unique_ptr<std::uint8_t[]> flat_perms_owner_;
    std::uint8_t* flat_perms_{};
    std::vector<std::unique_ptr<std::array<std::uint8_t,PAGE>>> retired_pages_;
    mutable std::recursive_mutex mutex_;
    bool single_threaded_{false};
    bool multithreaded_{false};
    bool lock_free_pages_{false};
    void sync_page_table(const Region& r,std::size_t first,std::size_t last) {
        if((r.base&(PAGE-1))!=0)return;
        const std::size_t base_page=std::size_t(r.base>>12);
        for(std::size_t i=first;i<=last;++i) {
            const auto& p=r.pages[i];
            auto& entry=page_table_[base_page+i];
            std::atomic_ref<std::uint8_t*> data_ref(entry.data);
            data_ref.store(nullptr,std::memory_order_release);
            std::uint8_t fperm=0;
            if(p.committed()) {
                entry.valid_bytes=U32(std::min<std::size_t>(PAGE,r.size-i*PAGE));
                entry.permissions=std::uint16_t(p.permissions);
                entry.owned=p.owned();
                data_ref.store(const_cast<std::uint8_t*>(p.bytes()),std::memory_order_release);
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
            std::atomic_ref<std::uint8_t*>(entry.data).store(nullptr,std::memory_order_release);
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
    static std::uint64_t next_exec_epoch() noexcept {
        static std::atomic<std::uint64_t> counter{1};
        return counter.fetch_add(1,std::memory_order_relaxed);
    }
    std::atomic<std::uint64_t> exec_epoch_{next_exec_epoch()};
    void bump_exec_epoch() noexcept { exec_epoch_.store(next_exec_epoch(),std::memory_order_release); }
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
    U32 load_slow(U32 a,unsigned w) {
        auto guard=lock();width_check(w);
        const unsigned bytes=w>>3;
        const std::size_t off=a&(PAGE-1);
        const auto& entry=page_table_[a>>12];
        if(entry.data && (entry.permissions&Read) && off+bytes<=entry.valid_bytes) {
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
    std::uint8_t* flat_base() const noexcept { return flat_arena_; }
    const std::uint8_t* flat_perms() const noexcept { return flat_perms_; }
    std::uint8_t* flat_perms_mut() const noexcept { return flat_perms_; }
    void save_snapshot(std::ostream& out) {
        auto guard=lock();
        constexpr char magic[8]={'W','2','W','S','N','A','P','1'};
        out.write(magic,8);
        const std::uint32_t reg_count=std::uint32_t(regions_.size());
        out.write(reinterpret_cast<const char*>(&reg_count),4);
        for(const auto& [base,r]:regions_) {
            const std::uint32_t sz=std::uint32_t(r.size);
            const std::uint32_t aperms=r.allocation_permissions;
            std::uint32_t committed_count=0;
            for(const auto& p:r.pages)if(p.committed())++committed_count;
            out.write(reinterpret_cast<const char*>(&base),4);
            out.write(reinterpret_cast<const char*>(&sz),4);
            out.write(reinterpret_cast<const char*>(&aperms),4);
            out.write(reinterpret_cast<const char*>(&committed_count),4);
            static constexpr std::array<char,PAGE> kZeroPage{};
            for(std::uint32_t idx=0;idx<r.pages.size();++idx) {
                const auto& p=r.pages[idx];
                if(!p.committed())continue;
                const std::uint32_t perms=p.permissions;
                out.write(reinterpret_cast<const char*>(&idx),4);
                out.write(reinterpret_cast<const char*>(&perms),4);
                if(perms&Read)out.write(reinterpret_cast<const char*>(p.bytes()),PAGE);
                else out.write(kZeroPage.data(),PAGE);
            }
        }
        if(!out)throw std::runtime_error("failed writing memory snapshot");
    }
    void save_snapshot(const std::filesystem::path& path) {
        std::ofstream out(path,std::ios::binary|std::ios::trunc);
        if(!out)throw std::runtime_error("cannot open snapshot for writing: "+path.string());
        save_snapshot(out);
    }
    void load_snapshot(std::istream& in) {
        auto guard=lock();
        char magic[8]{};
        in.read(magic,8);
        if(!in || std::memcmp(magic,"W2WSNAP1",8)!=0)throw std::runtime_error("invalid Win2Win snapshot header");
        // Release all existing reservations first.
        std::vector<U32> existing;
        existing.reserve(regions_.size());
        for(const auto& [base,r]:regions_){(void)r;existing.push_back(base);}
        for(const auto base:existing)release(base);
        std::uint32_t reg_count=0;
        in.read(reinterpret_cast<char*>(&reg_count),4);
        std::array<std::uint8_t,PAGE> page_buf{};
        for(std::uint32_t ri=0;ri<reg_count;++ri) {
            U32 base=0,sz=0,aperms=0,committed_count=0;
            in.read(reinterpret_cast<char*>(&base),4);
            in.read(reinterpret_cast<char*>(&sz),4);
            in.read(reinterpret_cast<char*>(&aperms),4);
            in.read(reinterpret_cast<char*>(&committed_count),4);
            if(!in)throw std::runtime_error("truncated Win2Win snapshot region header");
            reserve(base,sz,aperms);
            for(std::uint32_t ci=0;ci<committed_count;++ci) {
                std::uint32_t idx=0,perms=0;
                in.read(reinterpret_cast<char*>(&idx),4);
                in.read(reinterpret_cast<char*>(&perms),4);
                in.read(reinterpret_cast<char*>(page_buf.data()),PAGE);
                if(!in)throw std::runtime_error("truncated Win2Win snapshot page");
                const U32 page_va=base+idx*U32(PAGE);
                const std::size_t page_len=std::min<std::size_t>(PAGE,sz-std::size_t(idx)*PAGE);
                commit(page_va,page_len,Read|Write);
                initialize(page_va,std::span(page_buf).first(page_len));
                if(perms!=(Read|Write))protect(page_va,page_len,perms);
            }
        }
        bump_exec_epoch();
    }
    void load_snapshot(const std::filesystem::path& path) {
        std::ifstream in(path,std::ios::binary);
        if(!in)throw std::runtime_error("cannot open snapshot for reading: "+path.string());
        load_snapshot(in);
    }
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
        if(!size || size>512ull*1024*1024 || !available(base,size))throw GuestFault(FaultKind::memory,base,"invalid or overlapping reservation");
        regions_.emplace(base,Region{base,size,allocation_permissions,std::vector<Page>((size+PAGE-1)/PAGE)});
    }
    void commit(U32 base,std::size_t size,unsigned permissions) {
        auto guard=lock();auto& r=one_region(base,size);
        const auto first=(base-r.base)/PAGE,last=(std::size_t(base-r.base)+size-1)/PAGE;
        bool committed_any=false;
        if(flat_arena_ && (r.base&(PAGE-1))==0 && (r.size&(PAGE-1))==0) {
            // Commit all newly needed pages in the flat 4 GiB arena first.
            std::vector<std::size_t> newly_committed;
            for(auto i=first;i<=last;++i) {
                if(r.pages[i].committed())continue;
                auto* addr=flat_arena_+std::size_t(r.base)+i*PAGE;
                if(!detail::commit_flat_pages(addr,PAGE)) {
                    if(!multithreaded_) {
                        for(const auto idx:newly_committed)detail::decommit_flat_pages(flat_arena_+std::size_t(r.base)+idx*PAGE,PAGE);
                    }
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
        for(const auto& p:it->second.pages)if(p.committed() && (p.permissions&Execute)){touched_exec=true;break;}
        clear_page_table(it->second.base,it->second.size);
        if(multithreaded_) {
            for(auto& p:it->second.pages) {
                if(p.data)retired_pages_.push_back(std::move(p.data));
                p.arena=nullptr;
            }
        } else {
            for(auto& p:it->second.pages) {
                if(p.arena){detail::decommit_flat_pages(p.arena,PAGE);p.arena=nullptr;}
            }
        }
        regions_.erase(it);
        if(touched_exec)bump_exec_epoch();
    }
    void decommit(U32 base,std::size_t size) {
        auto guard=lock();auto& r=one_region(base,size);
        const auto first=(base-r.base)/PAGE,last=(std::size_t(base-r.base)+size-1)/PAGE;
        for(auto index=first;index<=last;++index)
            if(r.pages[index].external)throw GuestFault(FaultKind::memory,base,"cannot decommit external backing");
        bool touched_exec=false;
        for(auto index=first;index<=last;++index){
            if(r.pages[index].permissions&Execute)touched_exec=true;
            r.pages[index].permissions=0;
        }
        sync_page_table(r,first,last);
        for(auto index=first;index<=last;++index){
            if(multithreaded_ && r.pages[index].data)retired_pages_.push_back(std::move(r.pages[index].data));
            else r.pages[index].data.reset();
            if(r.pages[index].arena) {
                if(!multithreaded_)detail::decommit_flat_pages(r.pages[index].arena,PAGE);
                r.pages[index].arena=nullptr;
            }
        }
        if(touched_exec)bump_exec_epoch();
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
        if(flat_arena_ && lock_free_pages_ && n && n<=PAGE) [[likely]] {
            const std::size_t off=base&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[base>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[base>>12]).load(std::memory_order_acquire);
            if((perm&FLAT_WRITABLE) && off+n<=PAGE) [[likely]] {
                std::memcpy(flat_arena_+base,bytes.data(),n);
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
        if(flat_arena_ && lock_free_pages_ && n && n<=PAGE) [[likely]] {
            const std::size_t off=base&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[base>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[base>>12]).load(std::memory_order_acquire);
            if((perm&Read) && off+n<=PAGE) [[likely]] {
                std::memcpy(bytes.data(),flat_arena_+base,n);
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
        if(flat_arena_ && lock_free_pages_ && count && count<=PAGE) [[likely]] {
            const std::size_t off=destination&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[destination>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[destination>>12]).load(std::memory_order_acquire);
            if((perm&FLAT_WRITABLE) && off+count<=PAGE) [[likely]] {
                std::memset(flat_arena_+destination,value,count);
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
        if(lock_free_pages_) {
            const std::size_t n=expected.size();
            if(n && n<=PAGE) {
                const std::size_t off=base&(PAGE-1);
                auto& entry=page_table_[base>>12];
                const auto* ptr=single_threaded_?entry.data:std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
                if(ptr && (single_threaded_ || entry.owned) && (entry.permissions&Execute) && off+n<=entry.valid_bytes) {
                    const bool ok=std::memcmp(ptr+off,expected.data(),n)==0;
                    if(cacheable)*cacheable=ok && entry.owned && !(entry.permissions&Write);
                    return ok;
                }
            }
        }
        return verify_code_slow(base,expected,cacheable);
    }
    U32 load(U32 a,unsigned w) {
        if(flat_arena_ && lock_free_pages_) [[likely]] {
            const unsigned bytes=w>>3;
            const std::size_t off=a&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[a>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[a>>12]).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && (perm&Read) && off+bytes<=PAGE) [[likely]] {
                if(single_threaded_) {
                    if(w==32){U32 v;std::memcpy(&v,flat_arena_+a,4);return v;}
                    if(w==16){std::uint16_t v;std::memcpy(&v,flat_arena_+a,2);return v;}
                    return flat_arena_[a];
                }
                if(w==32) {
                    if((a&3u)==0)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(flat_arena_+a)).load(std::memory_order_relaxed);
                    U32 v=0;
                    for(unsigned i=0;i<4;++i)v|=U32(std::atomic_ref<std::uint8_t>(flat_arena_[std::size_t(a)+i]).load(std::memory_order_relaxed))<<(i*8);
                    return v;
                }
                if(w==16) {
                    if((a&1u)==0)return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(flat_arena_+a)).load(std::memory_order_relaxed);
                    return U32(std::atomic_ref<std::uint8_t>(flat_arena_[a]).load(std::memory_order_relaxed))|
                           (U32(std::atomic_ref<std::uint8_t>(flat_arena_[std::size_t(a)+1]).load(std::memory_order_relaxed))<<8);
                }
                return std::atomic_ref<std::uint8_t>(flat_arena_[a]).load(std::memory_order_relaxed);
            }
        }
        if(lock_free_pages_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            auto* ptr=single_threaded_?entry.data:std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && ptr && (single_threaded_ || entry.owned) && (entry.permissions&Read) && off+bytes<=entry.valid_bytes) {
                if(single_threaded_) {
                    if(w==32){U32 v;std::memcpy(&v,ptr+off,4);return v;}
                    if(w==16){std::uint16_t v;std::memcpy(&v,ptr+off,2);return v;}
                    return ptr[off];
                }
                if(w==32) {
                    if((off&3)==0)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr+off)).load(std::memory_order_relaxed);
                    U32 v=0;
                    for(unsigned i=0;i<4;++i)v|=U32(std::atomic_ref<std::uint8_t>(ptr[off+i]).load(std::memory_order_relaxed))<<(i*8);
                    return v;
                }
                if(w==16) {
                    if((off&1)==0)return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr+off)).load(std::memory_order_relaxed);
                    return U32(std::atomic_ref<std::uint8_t>(ptr[off]).load(std::memory_order_relaxed))|
                           (U32(std::atomic_ref<std::uint8_t>(ptr[off+1]).load(std::memory_order_relaxed))<<8);
                }
                return std::atomic_ref<std::uint8_t>(ptr[off]).load(std::memory_order_relaxed);
            }
        }
        return load_slow(a,w);
    }
    void store(U32 a,U32 v,unsigned w) {
        if(flat_arena_ && lock_free_pages_) [[likely]] {
            const unsigned bytes=w>>3;
            const std::size_t off=a&(PAGE-1);
            const std::uint8_t perm=single_threaded_?flat_perms_[a>>12]
                :std::atomic_ref<std::uint8_t>(flat_perms_[a>>12]).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && (perm&FLAT_WRITABLE) && off+bytes<=PAGE) [[likely]] {
                if(single_threaded_) {
                    if(w==32){std::memcpy(flat_arena_+a,&v,4);return;}
                    if(w==16){const auto v16=std::uint16_t(v);std::memcpy(flat_arena_+a,&v16,2);return;}
                    flat_arena_[a]=std::uint8_t(v);
                    return;
                }
                if(w==32) {
                    if((a&3u)==0){std::atomic_ref<U32>(*reinterpret_cast<U32*>(flat_arena_+a)).store(v,std::memory_order_relaxed);return;}
                    for(unsigned i=0;i<4;++i)std::atomic_ref<std::uint8_t>(flat_arena_[std::size_t(a)+i]).store(std::uint8_t(v>>(i*8)),std::memory_order_relaxed);
                    return;
                }
                if(w==16) {
                    if((a&1u)==0){std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(flat_arena_+a)).store(std::uint16_t(v),std::memory_order_relaxed);return;}
                    std::atomic_ref<std::uint8_t>(flat_arena_[a]).store(std::uint8_t(v),std::memory_order_relaxed);
                    std::atomic_ref<std::uint8_t>(flat_arena_[std::size_t(a)+1]).store(std::uint8_t(v>>8),std::memory_order_relaxed);
                    return;
                }
                std::atomic_ref<std::uint8_t>(flat_arena_[a]).store(std::uint8_t(v),std::memory_order_relaxed);
                return;
            }
        }
        if(lock_free_pages_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            auto* ptr=single_threaded_?entry.data:std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if((w==32 || w==16 || w==8) && ptr && (single_threaded_ || entry.owned) && (entry.permissions&Write) && off+bytes<=entry.valid_bytes) {
                if(entry.permissions&Execute)bump_exec_epoch();
                if(single_threaded_) {
                    if(w==32){std::memcpy(ptr+off,&v,4);return;}
                    if(w==16){const auto v16=std::uint16_t(v);std::memcpy(ptr+off,&v16,2);return;}
                    ptr[off]=std::uint8_t(v);
                    return;
                }
                if(w==32) {
                    if((off&3)==0){std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr+off)).store(v,std::memory_order_relaxed);return;}
                    for(unsigned i=0;i<4;++i)std::atomic_ref<std::uint8_t>(ptr[off+i]).store(std::uint8_t(v>>(i*8)),std::memory_order_relaxed);
                    return;
                }
                if(w==16) {
                    if((off&1)==0){std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr+off)).store(std::uint16_t(v),std::memory_order_relaxed);return;}
                    std::atomic_ref<std::uint8_t>(ptr[off]).store(std::uint8_t(v),std::memory_order_relaxed);
                    std::atomic_ref<std::uint8_t>(ptr[off+1]).store(std::uint8_t(v>>8),std::memory_order_relaxed);
                    return;
                }
                std::atomic_ref<std::uint8_t>(ptr[off]).store(std::uint8_t(v),std::memory_order_relaxed);
                return;
            }
        }
        store_slow(a,v,w);
    }
    U32 atomic_xchg(U32 a,unsigned w,U32 desired) {
        if(multithreaded_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            auto* ptr=std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if(ptr && entry.owned && (entry.permissions&(Read|Write))==(Read|Write) && off+bytes<=entry.valid_bytes && (off&(bytes-1))==0) {
                if(entry.permissions&Execute)bump_exec_epoch();
                if(w==32)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr+off)).exchange(desired,std::memory_order_acq_rel);
                if(w==16)return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr+off)).exchange(std::uint16_t(desired),std::memory_order_acq_rel);
                if(w==8)return std::atomic_ref<std::uint8_t>(ptr[off]).exchange(std::uint8_t(desired),std::memory_order_acq_rel);
            }
        }
        auto guard=lock();
        const U32 old=load(a,w);
        store(a,desired,w);
        return old;
    }
    bool atomic_cmpxchg(U32 a,unsigned w,U32& expected,U32 desired) {
        if(multithreaded_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            auto* ptr=std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if(ptr && entry.owned && (entry.permissions&(Read|Write))==(Read|Write) && off+bytes<=entry.valid_bytes && (off&(bytes-1))==0) {
                if(entry.permissions&Execute)bump_exec_epoch();
                if(w==32)return std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr+off)).compare_exchange_strong(expected,desired,std::memory_order_acq_rel,std::memory_order_acquire);
                if(w==16){std::uint16_t exp=std::uint16_t(expected);const bool ok=std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr+off)).compare_exchange_strong(exp,std::uint16_t(desired),std::memory_order_acq_rel,std::memory_order_acquire);expected=exp;return ok;}
                if(w==8){std::uint8_t exp=std::uint8_t(expected);const bool ok=std::atomic_ref<std::uint8_t>(ptr[off]).compare_exchange_strong(exp,std::uint8_t(desired),std::memory_order_acq_rel,std::memory_order_acquire);expected=exp;return ok;}
            }
        }
        auto guard=lock();
        const U32 cur=load(a,w);
        if(cur==expected){store(a,desired,w);return true;}
        store(a,cur,w);
        expected=cur;
        return false;
    }
    bool atomic_cmpxchg64(U32 a,std::uint64_t& expected,std::uint64_t desired) {
        if(multithreaded_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            auto* ptr=std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if(ptr && entry.owned && (entry.permissions&(Read|Write))==(Read|Write) && off+8<=entry.valid_bytes && (off&7)==0) {
                if(entry.permissions&Execute)bump_exec_epoch();
                return std::atomic_ref<std::uint64_t>(*reinterpret_cast<std::uint64_t*>(ptr+off)).compare_exchange_strong(expected,desired,std::memory_order_acq_rel,std::memory_order_acquire);
            }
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
        if(multithreaded_) {
            auto& entry=page_table_[a>>12];
            const std::size_t off=a&(PAGE-1);
            const unsigned bytes=w>>3;
            auto* ptr=std::atomic_ref<std::uint8_t*>(entry.data).load(std::memory_order_acquire);
            if(ptr && entry.owned && (entry.permissions&(Read|Write))==(Read|Write) && off+bytes<=entry.valid_bytes && (off&(bytes-1))==0) {
                if(entry.permissions&Execute)bump_exec_epoch();
                if(w==32) {
                    auto ref=std::atomic_ref<U32>(*reinterpret_cast<U32*>(ptr+off));
                    U32 cur=ref.load(std::memory_order_relaxed);
                    for(;;) {
                        const U32 next=fn(cur);
                        if(ref.compare_exchange_weak(cur,next,std::memory_order_acq_rel,std::memory_order_acquire))return cur;
                    }
                }
                if(w==16) {
                    auto ref=std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(ptr+off));
                    std::uint16_t cur=ref.load(std::memory_order_relaxed);
                    for(;;) {
                        const auto next=std::uint16_t(fn(cur));
                        if(ref.compare_exchange_weak(cur,next,std::memory_order_acq_rel,std::memory_order_acquire))return cur;
                    }
                }
                if(w==8) {
                    auto ref=std::atomic_ref<std::uint8_t>(ptr[off]);
                    std::uint8_t cur=ref.load(std::memory_order_relaxed);
                    for(;;) {
                        const auto next=std::uint8_t(fn(cur));
                        if(ref.compare_exchange_weak(cur,next,std::memory_order_acq_rel,std::memory_order_acquire))return cur;
                    }
                }
            }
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
    std::uint8_t* base;
    std::uint8_t* perms;
    explicit FlatMem(Memory& mem) noexcept
        : m(mem),
          base(mem.is_fast_page_table() ? mem.flat_base() : nullptr),
          perms(mem.flat_perms_mut()) {
#ifdef WIN2WIN_HW_FAULT_MEM
        if(base)detail::install_hw_fault_translator(base);
#endif
    }
    Memory::U32 load(Memory::U32 a,unsigned w) const {
        if(base) [[likely]] {
#ifdef WIN2WIN_HW_FAULT_MEM
            if(w==32) {
                if((a&3u)==0) [[likely]] return std::atomic_ref<Memory::U32>(*reinterpret_cast<Memory::U32*>(base+a)).load(std::memory_order_relaxed);
                Memory::U32 v;std::memcpy(&v,base+a,4);return v;
            }
            if(w==16) {
                if((a&1u)==0) [[likely]] return std::atomic_ref<std::uint16_t>(*reinterpret_cast<std::uint16_t*>(base+a)).load(std::memory_order_relaxed);
                std::uint16_t v;std::memcpy(&v,base+a,2);return v;
            }
            return std::atomic_ref<std::uint8_t>(base[a]).load(std::memory_order_relaxed);
#else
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
#endif
        }
        return m.load(a,w);
    }
    void store(Memory::U32 a,Memory::U32 v,unsigned w) const {
        if(base) [[likely]] {
            const unsigned bytes=w>>3;
#ifdef WIN2WIN_HW_FAULT_MEM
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
#else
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
#endif
        }
        m.store(a,v,w);
    }
};
}
