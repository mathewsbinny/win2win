#include "../snapshot_checksum.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <bitset>
#include <iterator>
#include <ranges>
#include <cstring>
#include <fstream>
#include <tuple>

namespace wr {
namespace {
// These fields are serialized in this order by every process format.
constexpr std::array snapshot_state_fields{
    &Win32State::next_heap, &Win32State::next_handle, &Win32State::process_heap, &Win32State::crt_heap,
    &Win32State::command_line, &Win32State::wide_command_line, &Win32State::crt_fmode, &Win32State::crt_commode,
    &Win32State::crt_matherr, &Win32State::crt_app_type, &Win32State::crt_thread_locale,
    &Win32State::unhandled_exception_filter, &Win32State::crt_lock_base, &Win32State::crt_iob,
    &Win32State::crt_invalid_parameter_handler, &Win32State::crt_purecall_handler,
};
constexpr auto crt_heap_field =
    std::ranges::find(snapshot_state_fields, &Win32State::crt_heap) - snapshot_state_fields.begin();

void validate_snapshot_allocations(std::span<const Memory::SnapshotRegion> regions,
                                   const std::set<U32>& reservations,
                                   const std::map<U32, Win32State::Heap>& heaps,
                                   U32 crt_heap,
                                   const std::map<U32, Win32State::CrtAlignedBlock>& aligned_blocks) {
    const auto allocation = [&](U32 base) -> const Memory::SnapshotRegion& {
        const auto region = std::ranges::lower_bound(regions, base, {}, &Memory::SnapshotRegion::base);
        if (region == regions.end() || region->base != base)
            throw std::runtime_error("Win2Win process snapshot references a missing allocation");
        return *region;
    };
    auto owned = reservations;
    for (const auto base : reservations) (void)allocation(base);
    const auto claim_heap_allocation = [&](U32 base, U32 length) {
        const auto& region = allocation(base);
        const auto page_count = (std::uint64_t(region.size) + Memory::PAGE - 1) / Memory::PAGE;
        if (!owned.insert(base).second || region.size < length || region.committed_count != page_count)
            throw std::runtime_error("invalid Win2Win process snapshot heap allocation");
        return region.size;
    };

    for (const auto& entry : heaps) {
        using Heap = Win32State::Heap;
        const auto& heap = entry.second;
        struct Slab {
            U32 stride{};
            std::bitset<Heap::slab_size / Heap::slot_size(0)> slots;
        };
        std::map<U32, Slab> slabs;
        for (const auto base : heap.slabs) {
            if (claim_heap_allocation(base, Heap::slab_size) != Heap::slab_size)
                throw std::runtime_error("invalid Win2Win process snapshot slab allocation size");
            slabs.try_emplace(base);
        }
        const auto claim_slot = [&](U32 address, std::uint8_t bucket, U32 length) {
            const auto end = slabs.upper_bound(address);
            if (end == slabs.begin()) throw std::runtime_error("Win2Win process snapshot heap slot has no slab");
            auto& [base, slab] = *std::prev(end);
            const auto stride = Heap::slot_size(bucket);
            const auto offset = address - base;
            if (offset >= Heap::slab_size || offset % stride != 0 || length > stride ||
                (slab.stride != 0 && slab.stride != stride) || slab.slots.test(offset / stride))
                throw std::runtime_error("invalid Win2Win process snapshot heap slot");
            slab.stride = stride;
            slab.slots.set(offset / stride);
        };
        for (const auto& [address, size] : heap.blocks) {
            const auto bucket = heap.block_buckets.find(address);
            if (bucket == heap.block_buckets.end()) claim_heap_allocation(address, std::max(size, 1u));
            else claim_slot(address, bucket->second, size);
        }
        for (std::uint8_t bucket = 0; bucket < heap.free_lists.size(); ++bucket)
            for (const auto address : heap.free_lists[bucket]) claim_slot(address, bucket, 0);
        for (const auto& slab : slabs | std::views::values)
            if (!slab.stride || slab.slots.count() != Heap::slab_size / slab.stride)
                throw std::runtime_error("incomplete Win2Win process snapshot heap slab");
    }

    if (aligned_blocks.empty()) return;
    const auto owner = heaps.find(crt_heap);
    if (owner == heaps.end())
        throw std::runtime_error("Win2Win process snapshot aligned allocations have no CRT heap");
    const auto& heap = owner->second;
    std::set<U32> aligned_bases;
    for (const auto& [address, block] : aligned_blocks) {
        if (!heap.blocks.contains(block.base) || !aligned_bases.insert(block.base).second)
            throw std::runtime_error("invalid Win2Win process snapshot aligned allocation owner");
        const auto bucket = heap.block_buckets.find(block.base);
        const auto capacity = bucket == heap.block_buckets.end()
            ? allocation(block.base).size : Win32State::Heap::slot_size(bucket->second);
        // Older snapshots may record the old requested heap size after an in-place resize.
        // The reservation or slot capacity remains authoritative for those snapshots.
        if (std::uint64_t(address) < std::uint64_t(block.base) + sizeof(U32) ||
            std::uint64_t(address) + std::max(block.size, 1u) > std::uint64_t(block.base) + capacity)
            throw std::runtime_error("invalid Win2Win process snapshot aligned allocation bounds");
    }
}

struct SnapshotReader {
    std::istream& input;

    void read_bytes(char* data, std::streamsize size) const {
        if (!input.read(data, size)) throw std::runtime_error("truncated Win2Win process snapshot metadata");
    }

    template <typename T = U32>
    T get() const {
        T value{};
        read_bytes(reinterpret_cast<char*>(&value), sizeof(value));
        return value;
    }
};
}

void Process::bind_snapshot_image(const Image& image, std::span<const LiftedImage> lifted) {
    std::string identity = "win2win.snapshot-image.v1";
#ifdef _WIN32
    // Removing registrations changes the addresses of later guest API thunks.
#ifndef WIN2WIN_RUNTIME_WINHTTP
    identity += "/no-winhttp";
#endif
#ifndef WIN2WIN_RUNTIME_IPHELPER
    identity += "/no-iphelper";
#endif
#ifndef WIN2WIN_RUNTIME_NETBIOS
    identity += "/no-netbios";
#endif
#ifndef WIN2WIN_RUNTIME_WAVEAUDIO
    identity += "/no-waveaudio";
#endif
#ifndef WIN2WIN_RUNTIME_DIRECTSOUND
    identity += "/no-directsound";
#endif
#endif
    const auto append_word = [&](U32 word) {
        for (unsigned shift = 0; shift < 32; shift += 8)
            identity.push_back(static_cast<char>((word >> shift) & 0xffu));
    };
    const auto append_image = [&](const Image& pe, std::string_view digest) {
        append_word(pe.base);
        append_word(pe.size);
        append_word(pe.entry);
        identity.append(digest);
    };
    append_image(image, input_sha256);
    append_word(options.stack_base);
    append_word(options.stack_size);
    append_word(options.teb);
    for (const auto& module : lifted) {
        append_word(static_cast<U32>(module.name.size()));
        identity.append(module.name);
        append_image(module.image, sha256(module.image.bytes));
    }
    snapshot_image_identity_ = sha256(std::span(
        reinterpret_cast<const std::uint8_t*>(identity.data()), identity.size()));
}

void Process::save_snapshot(const std::filesystem::path& path) {
    if(!loaded_)throw std::runtime_error("cannot snapshot an unloaded process");
    if(has_live_guest_workers())throw std::runtime_error("cannot snapshot while guest worker threads are running");
    if (has_active_deferred_static_tls()) throw std::runtime_error("cannot snapshot while a late-loaded TLS module is active");
    if (has_dynamic_lifted_modules()) throw std::runtime_error("cannot snapshot while a late-loaded lifted DLL is active");
    if (!fls_callbacks_.empty() || !fls_threads_.empty() || !fls_freeing_.empty())
        throw std::runtime_error("cannot snapshot while fiber-local storage is active");
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) throw std::runtime_error("cannot open process snapshot for writing: " + path.string());
    detail::SnapshotChecksumBuffer checksummed(*file.rdbuf());
    std::ostream out(&checksummed);
    auto write_pod=[&](const auto& v){out.write(reinterpret_cast<const char*>(&v),sizeof(v));};
    auto& w=state();
    out.write(w.file_apis_ansi ? "W2WPROC5" : "W2WPROC6", 8);
    out.write(snapshot_image_identity_.data(), static_cast<std::streamsize>(snapshot_image_identity_.size()));
    write_pod(cpu.r);
    write_pod(cpu.eip);
    write_pod(cpu.flags);
    write_pod(cpu.defined_flags);
    write_pod(cpu.fs_base);
    const std::uint8_t fs_v=cpu.fs_valid?1u:0u;
    write_pod(fs_v);
    write_pod(cpu.fp.bytes);
    write_pod(cpu.segment_selectors);
    write_pod(last_error);
    write_pod(executed_instructions);
    write_pod(fallback_interpreted_instructions_.load(std::memory_order_relaxed));
    write_pod(api_calls);
    const auto tls_state=static_cast<std::uint32_t>(tls_callback_state_);
    write_pod(tls_state);
    if (!w.file_apis_ansi) write_pod(std::uint8_t{0});
    const auto write_u32_map=[&](const std::map<U32,U32>& m) {
        const std::uint32_t n=std::uint32_t(m.size());write_pod(n);
        for(const auto& [k,v]:m){write_pod(k);write_pod(v);}
    };
    const auto write_u32_set=[&](const std::set<U32>& s) {
        const std::uint32_t n=std::uint32_t(s.size());write_pod(n);
        for(const auto v:s)write_pod(v);
    };
    write_u32_map(w.tls);
    write_u32_set(w.tls_used);
    write_u32_set(w.virtual_reservations);
    {
        const std::uint32_t nh=std::uint32_t(w.heaps.size());write_pod(nh);
        for(const auto& [h,heap]:w.heaps) {
            write_pod(h);write_pod(heap.maximum);write_u32_map(heap.blocks);
            const std::uint32_t nb=std::uint32_t(heap.block_buckets.size());write_pod(nb);
            for(const auto& [ptr,b]:heap.block_buckets){write_pod(ptr);write_pod(b);}
            for(const auto& fl:heap.free_lists) {
                const std::uint32_t nfl=std::uint32_t(fl.size());write_pod(nfl);
                for(const auto ptr:fl)write_pod(ptr);
            }
            const std::uint32_t ns=std::uint32_t(heap.slabs.size());write_pod(ns);
            for(const auto s:heap.slabs)write_pod(s);
        }
    }
    {
        const std::uint32_t na=std::uint32_t(w.crt_aligned_blocks.size());write_pod(na);
        for(const auto& [k,b]:w.crt_aligned_blocks){write_pod(k);write_pod(b.base);write_pod(b.size);}
    }
    {
        const std::uint32_t no=std::uint32_t(w.crt_onexit.size());write_pod(no);
        for(const auto v:w.crt_onexit)write_pod(v);
    }
    for (auto field : snapshot_state_fields) write_pod(w.*field);
    {
        std::vector<std::tuple<U32,std::string,std::uint8_t,std::uint8_t,std::uint8_t,U32,U32,std::int64_t>> open_files;
        for(const auto& [fh,f]:w.files) {
            if(!f.owned || !f.stream || f.pipe || f.path.empty())continue;
            std::int64_t pos=0;
            if(f.read_cache && f.read_cache->pos_valid) {
                pos=std::int64_t(f.read_cache->logical_pos);
            } else {
#ifdef _WIN32
                pos=_ftelli64(f.stream.get());
#else
                pos=std::ftell(f.stream.get());
#endif
            }
            const auto u8=f.path.u8string();
            open_files.emplace_back(fh,std::string(reinterpret_cast<const char*>(u8.data()),u8.size()),
                std::uint8_t(f.read?1:0),std::uint8_t(f.write?1:0),std::uint8_t(f.overlapped?1:0),
                f.type,f.share,pos>=0?pos:0);
        }
        const std::uint32_t nf=std::uint32_t(open_files.size());write_pod(nf);
        for(const auto& [fh,ps,rd,wr_b,ov,tp,sh,pos]:open_files) {
            write_pod(fh);
            const std::uint32_t plen=std::uint32_t(ps.size());write_pod(plen);
            if(plen)out.write(ps.data(),plen);
            write_pod(rd);write_pod(wr_b);write_pod(ov);write_pod(tp);write_pod(sh);write_pod(pos);
        }
    }
    memory.save_snapshot(out);
    const auto checksum = checksummed.checksum();
    file.write(reinterpret_cast<const char*>(&checksum), sizeof(checksum));
    file.close();
    if (!file) throw std::runtime_error("failed writing process snapshot: " + path.string());
}

void Process::load_snapshot(const std::filesystem::path& path) {
    if (!loaded_) throw std::runtime_error("cannot restore snapshot into an unloaded process");
    if (has_live_guest_workers()) throw std::runtime_error("cannot restore snapshot while guest worker threads are running");
    if (has_active_deferred_static_tls()) throw std::runtime_error("cannot restore snapshot while a late-loaded TLS module is active");
    if (has_dynamic_lifted_modules()) throw std::runtime_error("cannot restore snapshot while a late-loaded lifted DLL is active");
    if (!fls_callbacks_.empty() || !fls_threads_.empty() || !fls_freeing_.empty())
        throw std::runtime_error("cannot restore snapshot while fiber-local storage is active");
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open process snapshot for reading: " + path.string());
    char magic[8]{};
    in.read(magic, sizeof(magic));
    const bool v1 = std::memcmp(magic, "W2WPROC1", sizeof(magic)) == 0;
    const bool v2 = std::memcmp(magic, "W2WPROC2", sizeof(magic)) == 0;
    const bool v3 = std::memcmp(magic, "W2WPROC3", sizeof(magic)) == 0;
    const bool v4 = std::memcmp(magic, "W2WPROC4", sizeof(magic)) == 0;
    const bool v5 = std::memcmp(magic, "W2WPROC5", sizeof(magic)) == 0;
    const bool v6 = std::memcmp(magic, "W2WPROC6", sizeof(magic)) == 0;
    const bool has_checksum = v4 || v5 || v6;
    if (!in || (!v1 && !v2 && !v3 && !has_checksum))
        throw std::runtime_error("invalid Win2Win process snapshot header");

    const auto header_crc = crc32(0, std::span(reinterpret_cast<const std::uint8_t*>(magic), sizeof(magic)));
    detail::SnapshotChecksumBuffer checksummed(*in.rdbuf(), header_crc);
    std::istream checked_input(&checksummed);
    const SnapshotReader reader{has_checksum ? checked_input : in};
    if (v5 || v6) {
        std::array<char, 64> identity{};
        reader.read_bytes(identity.data(), identity.size());
        if (std::string_view(identity.data(), identity.size()) != snapshot_image_identity_)
            throw std::runtime_error("Win2Win process snapshot image or load layout does not match");
    }
    const auto read_flag = [&] {
        const auto value = reader.get<std::uint8_t>();
        if (value > 1) throw std::runtime_error("invalid Win2Win process snapshot flag");
        return value != 0;
    };
    const auto read_map = [&] {
        std::map<U32, U32> result;
        for (auto remaining = reader.get(); remaining != 0; --remaining) {
            const auto key = reader.get();
            const auto value = reader.get();
            if (!result.emplace(key, value).second)
                throw std::runtime_error("duplicate Win2Win process snapshot map key");
        }
        return result;
    };
    const auto read_set = [&] {
        std::set<U32> result;
        for (auto remaining = reader.get(); remaining != 0; --remaining)
            if (!result.insert(reader.get()).second)
                throw std::runtime_error("duplicate Win2Win process snapshot set entry");
        return result;
    };
    const auto read_vector = [&] {
        std::vector<U32> result;
        for (auto remaining = reader.get(); remaining != 0; --remaining) result.push_back(reader.get());
        return result;
    };

    // Keep fields outside the on-disk format, including runtime observer pointers.
    auto restored_cpu = cpu;
    restored_cpu.r = reader.get<decltype(cpu.r)>();
    restored_cpu.eip = reader.get();
    restored_cpu.flags = reader.get();
    restored_cpu.defined_flags = reader.get();
    restored_cpu.fs_base = reader.get();
    restored_cpu.fs_valid = read_flag();
    restored_cpu.fp.bytes = reader.get<decltype(cpu.fp.bytes)>();
    restored_cpu.segment_selectors = reader.get<decltype(cpu.segment_selectors)>();
    const auto restored_error = reader.get();
    const auto retired = reader.get<std::uint64_t>();
    const auto fallback = (v3 || has_checksum) ? reader.get<std::uint64_t>() : 0;
    const auto calls = reader.get<std::uint64_t>();
    const auto tls_state = reader.get();
    if (tls_state > static_cast<U32>(TlsCallbackState::finished))
        throw std::runtime_error("invalid Win2Win process snapshot TLS callback state");

    const bool file_apis_ansi = !v6 || read_flag();
    auto tls = read_map();
    auto tls_used = read_set();
    auto reservations = read_set();
    std::map<U32, Win32State::Heap> heaps;
    for (auto remaining = reader.get(); remaining != 0; --remaining) {
        const auto handle = reader.get();
        Win32State::Heap heap;
        heap.maximum = reader.get();
        heap.blocks = read_map();
        if (!v1) {
            for (auto buckets = reader.get(); buckets != 0; --buckets) {
                const auto address = reader.get();
                const auto bucket = reader.get<std::uint8_t>();
                if (bucket >= heap.free_lists.size() || !heap.blocks.contains(address) ||
                    !heap.block_buckets.emplace(address, bucket).second)
                    throw std::runtime_error("invalid Win2Win process snapshot heap bucket entry");
            }
            for (auto& list : heap.free_lists) list = read_vector();
            heap.slabs = read_vector();
        }
        if (!heaps.emplace(handle, std::move(heap)).second)
            throw std::runtime_error("duplicate Win2Win process snapshot heap handle");
    }
    decltype(Win32State::crt_aligned_blocks) aligned_blocks;
    for (auto remaining = reader.get(); remaining != 0; --remaining) {
        const auto address = reader.get();
        const auto base = reader.get();
        const auto size = reader.get();
        if (!aligned_blocks.emplace(address, Win32State::CrtAlignedBlock{base, size}).second)
            throw std::runtime_error("duplicate Win2Win process snapshot aligned block");
    }
    auto onexit = read_vector();
    std::array<U32, snapshot_state_fields.size()> state_fields{};
    for (auto& field : state_fields) field = reader.get();

    decltype(Win32State::files) files;
    std::map<U32, std::int64_t> file_positions;
    for (auto remaining = reader.get(); remaining != 0; --remaining) {
        const auto handle = reader.get();
        std::u8string path_bytes;
        std::array<char8_t, 4096> buffer;
        for (auto bytes = reader.get(); bytes != 0;) {
            const auto chunk = std::min<std::size_t>(bytes, buffer.size());
            reader.read_bytes(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(chunk));
            path_bytes.append(buffer.data(), chunk);
            bytes -= static_cast<U32>(chunk);
        }
        if (path_bytes.empty() || path_bytes.find(u8'\0') != std::u8string::npos)
            throw std::runtime_error("invalid Win2Win process snapshot file path");
        Win32State::File file;
        file.path = std::filesystem::path(path_bytes);
        file.read = read_flag();
        file.write = read_flag();
        file.overlapped = read_flag();
        file.type = reader.get();
        file.share = reader.get();
        const auto offset = reader.get<std::int64_t>();
        if (offset < 0 || !files.emplace(handle, std::move(file)).second)
            throw std::runtime_error("invalid Win2Win process snapshot file entry");
        file_positions.emplace(handle, offset);
    }
    auto main_tls = tls;
    memory.load_snapshot(reader.input, [&](std::span<const Memory::SnapshotRegion> regions) {
        if (has_checksum && !detail::verify_snapshot_checksum(in, checksummed.checksum()))
            throw std::runtime_error("invalid Win2Win process snapshot checksum or trailer");
        validate_snapshot_allocations(regions, reservations, heaps, state_fields[crt_heap_field], aligned_blocks);
    });

    // Reopen only after the memory record has passed validation. Missing host
    // files have always been skipped. Restoring never creates or truncates them.
    for (const auto& [handle, offset] : file_positions) {
        auto& file = files.at(handle);
#ifdef _WIN32
        auto* raw = _wfopen(file.path.c_str(), file.write ? L"r+b" : L"rb");
#else
        auto* raw = std::fopen(file.path.c_str(), file.write ? "r+b" : "rb");
#endif
        if (!raw) {
            files.erase(handle);
            continue;
        }
        file.stream = std::shared_ptr<std::FILE>(raw, &std::fclose);
        file.owned = true;
#ifdef _WIN32
        _fseeki64(raw, offset, SEEK_SET);
#else
        std::fseek(raw, long(offset), SEEK_SET);
#endif
    }
    auto& w = state();
    cpu = restored_cpu;
    last_error = restored_error;
    executed_instructions = retired;
    mt_executed_instructions_.store(retired, std::memory_order_relaxed);
    fallback_interpreted_instructions_.store(fallback, std::memory_order_relaxed);
    api_calls = calls;
    tls_callback_state_ = static_cast<TlsCallbackState>(tls_state);
    w.tls = std::move(tls);
    w.tls_used = std::move(tls_used);
    w.virtual_reservations = std::move(reservations);
    w.heaps = std::move(heaps);
    w.crt_aligned_blocks = std::move(aligned_blocks);
    w.crt_onexit = std::move(onexit);
    w.file_apis_ansi = file_apis_ansi;
    for (std::size_t i = 0; i < snapshot_state_fields.size(); ++i)
        w.*snapshot_state_fields[i] = state_fields[i];
    w.files = std::move(files);
    main_slot_.context = cpu;
    main_slot_.last_error = last_error;
    main_slot_.tls = std::move(main_tls);
}

} // namespace wr
