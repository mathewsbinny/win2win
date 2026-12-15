#include "win2win/memory.hpp"

namespace wr {

void Memory::width_check(unsigned w) {
    if(w!=8 && w!=16 && w!=32)throw std::runtime_error("unsupported memory width");
}

bool Memory::verify_code_slow(U32 base,std::span<const std::uint8_t> expected,bool* cacheable) {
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

Memory::U32 Memory::load_slow(U32 a,unsigned w) {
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

void Memory::store_slow(U32 a,U32 v,unsigned w) {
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

std::span<const std::uint8_t> Memory::readable_chunk(U32 address,std::size_t maximum) {
    const auto& r=region(address,Read);
    const auto offset=std::size_t(address-r.base);
    const auto& page=r.pages.at(offset/PAGE);
    if(!page.committed())throw GuestFault(FaultKind::memory,address,"uncommitted guest memory",Read);
    if(!(page.permissions&Read))throw GuestFault(FaultKind::memory,address,"guest memory permission fault",Read);
    const auto length=std::min({maximum,PAGE-offset%PAGE,r.size-offset});
    return std::span(page.bytes()+offset%PAGE,length);
}

void Memory::fill(U32 destination,std::size_t count,std::uint8_t value) {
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

void Memory::move_bytes(U32 destination,U32 source,std::size_t count) {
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

int Memory::compare_bytes(U32 left,U32 right,std::size_t count) {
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

Memory::U32 Memory::c_string_length(U32 address, std::size_t count) {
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

void Memory::copy_c_string(U32 destination, U32 source, bool append,
                           std::size_t count) {
    auto guard = lock();
    if (append) destination += c_string_length(destination);
    const auto length = c_string_length(source, count);
    validate(destination, std::size_t(length) + 1, Write);
    move_bytes(destination, source, length);
    store(destination + length, 0, 8);
}

void Memory::copy_c_string_padded(U32 destination, U32 source, U32 count) {
    auto guard = lock();
    const auto length = c_string_length(source, count);
    validate(destination, count, Write);
    move_bytes(destination, source, length);
    if (length < count) fill(destination + length, count - length, 0);
}

int Memory::compare_c_strings(U32 left, U32 right, std::size_t count) {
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

Memory::U32 Memory::find_c_string_byte(U32 address, std::uint8_t needle, bool find_last) {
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

} // namespace wr
