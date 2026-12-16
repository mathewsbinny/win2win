#include "../snapshot_checksum.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include "win32_files.hpp"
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
constexpr auto next_handle_field =
    std::ranges::find(snapshot_state_fields, &Win32State::next_handle) - snapshot_state_fields.begin();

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
#ifndef WIN2WIN_RUNTIME_DIRECTINPUT8
    identity += "/no-directinput8";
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
    if (loader_owner_) throw std::runtime_error("cannot snapshot during a lifted DLL loader callback");
    if (main_thread_settings_.seh_dispatch_active || state().vectored_exceptions.dispatchers || state().vectored_continues.dispatchers)
        throw std::runtime_error("cannot snapshot during active exception dispatch");
    if (!fls_freeing_.empty() || tls_callback_state_==TlsCallbackState::detaching)
        throw std::runtime_error("cannot snapshot while FLS cleanup is in progress");
    if (fls_threads_.size()>fls_threads_.count(1))
        throw std::runtime_error("cannot snapshot another thread's fiber-local storage");
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) throw std::runtime_error("cannot open process snapshot for writing: " + path.string());
    detail::SnapshotChecksumBuffer checksummed(*file.rdbuf());
    std::ostream out(&checksummed);
    auto write_pod=[&](const auto& v){out.write(reinterpret_cast<const char*>(&v),sizeof(v));};
    auto& w=state();
    const bool lifted = std::ranges::any_of(modules_, [](const auto& item) { return item.second.image_size != 0; });
    const bool fiber_locals = !fls_callbacks_.empty() || !fls_threads_.empty() ||
        next_fls_thread_order_ || next_fls_slot_ != 1;
    const bool vectored = !w.vectored_exceptions.entries.empty() || !w.vectored_continues.entries.empty();
    const bool extended = fiber_locals || vectored;
    const char* version = vectored ? "W2WPROC9" : fiber_locals ? "W2WPROC8" :
        lifted ? "W2WPROC7" : w.file_apis_ansi ? "W2WPROC5" : "W2WPROC6";
    out.write(version, 8);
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
    if (extended || lifted || !w.file_apis_ansi) write_pod(std::uint8_t(w.file_apis_ansi));
    if (extended) {
        write_pod(std::uint8_t(lifted));
        write_pod(next_fls_slot_);
        write_pod(next_fls_thread_order_);
        write_pod(U32(fls_callbacks_.size()));
        for (const auto& [slot,target] : fls_callbacks_) {
            write_pod(slot);
            write_pod(target);
        }
        const auto main_fls=fls_threads_.find(1);
        write_pod(std::uint8_t(main_fls!=fls_threads_.end()));
        if (main_fls!=fls_threads_.end()) {
            write_pod(main_fls->second.order);
            write_pod(U32(main_fls->second.values.size()));
            for (const auto& [slot,value] : main_fls->second.values) {
                write_pod(slot);
                write_pod(value);
            }
        }

        write_pod(w.stdin_handle);
        write_pod(w.stdout_handle);
        write_pod(w.stderr_handle);
        const std::array streams{stdin,stdout,stderr};
        std::vector<std::pair<U32,U32>> bindings;
        for (const auto& [handle,binding] : w.files) {
            const auto stream=std::ranges::find(streams,binding.stream.get());
            if (!binding.owned && stream!=streams.end()) bindings.emplace_back(handle,U32(stream-streams.begin()));
        }
        write_pod(U32(bindings.size()));
        for (const auto& [handle,stream] : bindings) {
            write_pod(handle);
            write_pod(stream);
        }

        write_pod(next_thread_id_);
        write_pod(std::uint8_t(fast_cs_enabled()));
        write_pod(U32(w.critical_sections.size()));
        for (const auto& [address,section] : w.critical_sections) {
            write_pod(address);
            write_pod(section.owner);
            write_pod(section.depth);
        }
        std::shared_lock fast_lock(fast_cs_mu_);
        write_pod(U32(fast_cs_map_.size()));
        for (const auto& [address,section] : fast_cs_map_) {
            write_pod(address);
            write_pod(section->owner.load(std::memory_order_relaxed));
            write_pod(section->depth);
        }
    }
    if (lifted) {
        write_pod(next_module_);
        write_pod(U32(modules_.size()));
        for (const auto& [name, module] : modules_) {
            write_pod(U32(name.size()));
            out.write(name.data(), static_cast<std::streamsize>(name.size()));
            write_pod(module.handle);
            write_pod(module.references);
            write_pod(std::uint8_t(module.pinned));
            write_pod(std::uint8_t(module.visible));
            write_pod(std::uint8_t(module.thread_notifications));
            write_pod(U32(module.forward_dependencies.size()));
            for (const auto& dependency : module.forward_dependencies) write_pod(modules_.at(dependency).handle);
        }
        write_pod(U32(attached_lifted_modules_.size()));
        for (const auto& name : attached_lifted_modules_) write_pod(modules_.at(name).handle);
        write_pod(U32(std::ranges::count_if(static_tls_, [](const auto& item) { return !item.startup; })));
        for (const auto& item : static_tls_) {
            if (item.startup) continue;
            write_pod(item.module);
            write_pod(item.slot);
            const auto& block = item.blocks_by_thread.at(1);
            write_pod(block.slot_address);
            write_pod(block.address);
            write_pod(U32(item.initial.size()));
            if (!item.initial.empty())
                out.write(reinterpret_cast<const char*>(item.initial.data()), static_cast<std::streamsize>(item.initial.size()));
        }
    }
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
            write_pod(h);write_pod(heap.maximum);
            std::vector<std::pair<U32,U32>> sorted_blocks(heap.blocks.begin(),heap.blocks.end());
            std::sort(sorted_blocks.begin(),sorted_blocks.end());
            const std::uint32_t nblk=std::uint32_t(sorted_blocks.size());write_pod(nblk);
            for(const auto& [k,v]:sorted_blocks){write_pod(k);write_pod(v);}
            std::vector<std::pair<U32,std::uint8_t>> sorted_buckets(heap.block_buckets.begin(),heap.block_buckets.end());
            std::sort(sorted_buckets.begin(),sorted_buckets.end());
            const std::uint32_t nb=std::uint32_t(sorted_buckets.size());write_pod(nb);
            for(const auto& [ptr,b]:sorted_buckets){write_pod(ptr);write_pod(b);}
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
    if (vectored) {
        for (const auto* handlers : {&w.vectored_exceptions,&w.vectored_continues}) {
            write_pod(U32(handlers->entries.size()));
            for (const auto& handler : handlers->entries) {
                write_pod(handler.handle);
                write_pod(handler.target);
            }
        }
    }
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
    if (loader_owner_) throw std::runtime_error("cannot restore snapshot during a lifted DLL loader callback");
    if (main_thread_settings_.seh_dispatch_active || state().vectored_exceptions.dispatchers || state().vectored_continues.dispatchers)
        throw std::runtime_error("cannot restore during active exception dispatch");
    if (!fls_freeing_.empty() || tls_callback_state_==TlsCallbackState::detaching)
        throw std::runtime_error("cannot restore snapshot while FLS cleanup is in progress");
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
    const bool v7 = std::memcmp(magic, "W2WPROC7", sizeof(magic)) == 0;
    const bool v8 = std::memcmp(magic, "W2WPROC8", sizeof(magic)) == 0;
    const bool v9 = std::memcmp(magic, "W2WPROC9", sizeof(magic)) == 0;
    const bool extended = v8 || v9;
    const bool has_checksum = v4 || v5 || v6 || v7 || extended;
    if (!v7 && !extended && has_dynamic_lifted_modules())
        throw std::runtime_error("legacy snapshot cannot restore over an active late-loaded lifted DLL");
    if (!in || (!v1 && !v2 && !v3 && !has_checksum))
        throw std::runtime_error("invalid Win2Win process snapshot header");

    const auto header_crc = crc32(0, std::span(reinterpret_cast<const std::uint8_t*>(magic), sizeof(magic)));
    detail::SnapshotChecksumBuffer checksummed(*in.rdbuf(), header_crc);
    std::istream checked_input(&checksummed);
    const SnapshotReader reader{has_checksum ? checked_input : in};
    if (v5 || v6 || v7 || extended) {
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

    const bool file_apis_ansi = !(v6 || v7 || extended) || read_flag();
    const bool restore_loader = v7 || (extended && read_flag());
    if (extended && restore_loader!=std::ranges::any_of(modules_,[](const auto& entry) { return entry.second.image_size != 0; }))
        throw std::runtime_error("invalid lifted DLL catalog in Win2Win process snapshot");
    decltype(fls_callbacks_) restored_callbacks;
    decltype(fls_threads_) restored_fls_threads;
    U32 restored_fls_slot=1;
    std::uint64_t restored_fls_order=0;
    std::array<U32,3> standard_handles{};
    std::map<U32,U32> standard_bindings;
    U32 restored_next_thread=next_thread_id_;
    decltype(Win32State::critical_sections) restored_critical_sections;
    decltype(fast_cs_map_) restored_fast_sections;
    if (extended) {
        const auto invalid_fls = [] {
            throw std::runtime_error("invalid fiber-local storage in Win2Win process snapshot");
        };
        const auto read_fls_map = [&](bool values) {
            std::map<U32,U32> result;
            const auto count=reader.get();
            if (count>=fls_limit) invalid_fls();
            for (U32 i=0; i<count; ++i) {
                const auto slot=reader.get();
                const auto value=reader.get();
                if (!slot || slot>=fls_limit || (values && !value) || !result.emplace(slot,value).second)
                    invalid_fls();
            }
            return result;
        };
        restored_fls_slot=reader.get();
        restored_fls_order=reader.get<std::uint64_t>();
        if (!restored_fls_slot || restored_fls_slot>fls_limit) invalid_fls();
        restored_callbacks=read_fls_map(false);
        if (read_flag()) {
            const auto order=reader.get<std::uint64_t>();
            if (order>=restored_fls_order) invalid_fls();
            restored_fls_threads.emplace(1,FlsThread{order,read_fls_map(true)});
        }

        for (auto& handle : standard_handles) handle=reader.get();
        const auto binding_count=reader.get();
        for (U32 i=0; i<binding_count; ++i) {
            const auto handle=reader.get();
            const auto stream=reader.get();
            if (!handle || stream>=standard_handles.size() || !standard_bindings.emplace(handle,stream).second)
                throw std::runtime_error("invalid standard stream in Win2Win process snapshot");
        }

        restored_next_thread=reader.get();
        const bool saved_fast_mode=read_flag();
        const auto invalid_lock = [] {
            throw std::runtime_error("invalid critical section in Win2Win process snapshot");
        };
        if (restored_next_thread<2) invalid_lock();
        const auto read_section = [&] {
            const auto address=reader.get();
            const auto owner=reader.get();
            const auto depth=reader.get();
            if (!address || owner>=restored_next_thread || bool(owner)!=bool(depth))
                invalid_lock();
            if (depth && saved_fast_mode!=fast_cs_enabled())
                throw std::runtime_error("cannot change critical section mode with an active lock in the snapshot");
            return std::tuple{address,owner,depth};
        };
        for (auto count=reader.get(); count; --count) {
            const auto [address,owner,depth]=read_section();
            if (!restored_critical_sections.emplace(address,Win32State::CriticalSection{owner,depth}).second)
                invalid_lock();
        }
        for (auto count=reader.get(); count; --count) {
            const auto [address,owner,depth]=read_section();
            auto section=std::make_unique<FastCS>();
            section->owner.store(owner,std::memory_order_relaxed);
            section->depth=depth;
            if (!restored_fast_sections.emplace(address,std::move(section)).second) invalid_lock();
        }
    }
    const auto invalid_loader = [] {
        throw std::runtime_error("invalid lifted DLL state in Win2Win process snapshot");
    };
    decltype(modules_) loader_records;
    std::vector<std::string> attached;
    std::vector<StaticTls> restored_static_tls;
    U32 next_module = next_module_;
    if (restore_loader) {
        next_module = reader.get();
        if (next_module < 0xe0000000u || next_module > 0xf0000000u || next_module%0x10000u)
            invalid_loader();
        std::map<U32,std::string> names_by_handle;
        std::map<std::string,std::vector<U32>> forwarders;
        const auto lifted_count = U32(std::ranges::count_if(modules_, [](const auto& item) { return item.second.image_size != 0; }));
        const auto module_count = reader.get();
        if (module_count < lifted_count || module_count - lifted_count > (next_module - 0xe0000000u)/0x10000u)
            invalid_loader();
        U32 restored_lifted = 0;
        for (U32 index=0; index<module_count; ++index) {
            const auto bytes=reader.get();
            if (!bytes || bytes>32768) invalid_loader();
            std::string name(bytes,'\0');
            reader.read_bytes(name.data(),bytes);
            if (name.find('\0')!=name.npos || name.find_first_of("/\\")!=name.npos) invalid_loader();
            Module module;
            module.handle=reader.get();
            module.references=reader.get();
            module.pinned=read_flag();
            module.visible=read_flag();
            module.thread_notifications=read_flag();
            const auto initial=modules_.find(name);
            if (initial!=modules_.end() && initial->second.image_size) {
                if (module.handle!=initial->second.handle ||
                    (!module.visible && module.references) ||
                    (initial->second.initial_mapping.empty() && !module.pinned))
                    invalid_loader();
                module.image_size=initial->second.image_size;
                ++restored_lifted;
            } else if (!module.visible || !module.references || module.handle<0xe0000000u ||
                       module.handle>=next_module || module.handle%0x10000u) {
                invalid_loader();
            }
            const auto count=reader.get();
            if (count>lifted_count || (count && (!module.visible || !module.image_size))) invalid_loader();
            auto& targets=forwarders[name];
            for (U32 edge=0; edge<count; ++edge) targets.push_back(reader.get());
            if (!names_by_handle.emplace(module.handle,name).second ||
                !loader_records.emplace(name,std::move(module)).second) invalid_loader();
        }
        if (restored_lifted!=lifted_count) invalid_loader();
        const auto known_handle = [&](U32 handle) -> const std::string& {
            const auto found=names_by_handle.find(handle);
            if (found==names_by_handle.end()) invalid_loader();
            return found->second;
        };
        for (const auto& [name,targets] : forwarders) {
            for (const auto handle : targets) {
                const auto& dependency=known_handle(handle);
                const auto& record=loader_records.at(dependency);
                auto& edges=loader_records.at(name).forward_dependencies;
                if (name==dependency || !record.image_size || !record.visible ||
                    std::ranges::find(edges,dependency)!=edges.end()) invalid_loader();
                edges.push_back(dependency);
            }
        }
        const auto attached_count=reader.get();
        if (attached_count>lifted_count) invalid_loader();
        std::set<std::string> attached_names;
        for (U32 index=0; index<attached_count; ++index) {
            const auto& name=known_handle(reader.get());
            const auto& record=loader_records.at(name);
            if (!record.visible || !record.image_size || !attached_names.insert(name).second) invalid_loader();
            attached.push_back(name);
        }
        for (const auto& [name,record] : loader_records) {
            if (!record.image_size) continue;
            if (record.visible!=attached_names.contains(name)) invalid_loader();
            if (record.visible)
                for (const auto& dependency : modules_.at(name).dependencies)
                    if (!attached_names.contains(dependency)) invalid_loader();
        }
        std::set<U32> slots, late_tls_modules, tls_blocks;
        for (const auto& item : static_tls_) {
            if (!item.startup) continue;
            restored_static_tls.push_back(item);
            slots.insert(item.slot);
        }
        const auto late_count=reader.get();
        if (late_count>deferred_static_tls_.size()) invalid_loader();
        for (U32 index=0; index<late_count; ++index) {
            StaticTls item;
            item.module=reader.get();
            item.slot=reader.get();
            const auto slot_address=reader.get();
            const auto block=reader.get();
            const auto bytes=reader.get();
            const auto definition=deferred_static_tls_.find(item.module);
            if (definition==deferred_static_tls_.end() || !attached_names.contains(known_handle(item.module)) ||
                !late_tls_modules.insert(item.module).second || item.slot>=1088 || !slots.insert(item.slot).second ||
                !tls_blocks.insert(block).second || bytes>16u*1024u*1024u ||
                bytes!=std::uint64_t(definition->second.raw_end - definition->second.raw_start)+definition->second.zero_fill)
                invalid_loader();
            item.initial.resize(bytes);
            if (bytes) reader.read_bytes(reinterpret_cast<char*>(item.initial.data()),bytes);
            item.blocks_by_thread.emplace(1,StaticTls::Block{slot_address,block});
            restored_static_tls.push_back(std::move(item));
        }
        for (const auto& [module, definition] : deferred_static_tls_) {
            (void)definition;
            if (attached_names.contains(known_handle(module))!=late_tls_modules.contains(module)) invalid_loader();
        }
    }
    auto tls = read_map();
    auto tls_used = read_set();
    auto reservations = read_set();
    std::map<U32, Win32State::Heap> heaps;
    for (auto remaining = reader.get(); remaining != 0; --remaining) {
        const auto handle = reader.get();
        Win32State::Heap heap;
        heap.maximum = reader.get();
        const auto loaded_blocks = read_map();
        heap.blocks.reserve(loaded_blocks.size());
        for (const auto& [addr, sz] : loaded_blocks) heap.blocks.emplace(addr, sz);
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

    Win32State::VectoredHandlers restored_exceptions, restored_continues;
    std::set<U32> handler_handles;
    if (v9) {
        const auto invalid_handler = [] {
            throw std::runtime_error("invalid vectored handler in Win2Win process snapshot");
        };
        const auto next = state_fields[next_handle_field];
        constexpr U32 first_handle=0xc0000000u, limit=0xe0000000u, stride=16;
        if (next<first_handle || next%stride) invalid_handler();
        for (auto* handlers : {&restored_exceptions,&restored_continues}) {
            const auto count=reader.get();
            if (count>(std::min(next,limit)-first_handle)/stride-handler_handles.size())
                invalid_handler();
            for (U32 i=0; i<count; ++i) {
                const auto handle=reader.get();
                const auto target=reader.get();
                if (handle<first_handle || handle>=std::min(next,limit) || handle%stride ||
                    heaps.contains(handle) || !handler_handles.insert(handle).second)
                    invalid_handler();
                // Win32 stores the callback address even if the DLL providing
                // it has become inactive; invocation still checks dispatch.
                handlers->entries.push_back({handle,target});
            }
        }
    }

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
    if (extended) {
        const std::array streams{stdin,stdout,stderr};
        for (const auto& [handle,index] : standard_bindings) {
            auto* stream=streams[index];
            Win32State::File file;
            file.stream=std::shared_ptr<std::FILE>(stream,[](std::FILE*) {});
            file.read=index==0;
            file.write=index!=0;
            file.type=host_stream_type(stream);
            if (!files.emplace(handle,std::move(file)).second)
                throw std::runtime_error("duplicate standard stream handle in Win2Win process snapshot");
        }
    }
    if (std::ranges::any_of(handler_handles,[&](U32 handle) { return files.contains(handle); }))
        throw std::runtime_error("vectored handler collides with a file handle in Win2Win process snapshot");
    auto main_tls = tls;
    memory.load_snapshot_validated(reader.input, [&](std::span<const Memory::SnapshotRegion> regions, const auto& word) {
        if (has_checksum && !detail::verify_snapshot_checksum(in, checksummed.checksum()))
            throw std::runtime_error("invalid Win2Win process snapshot checksum or trailer");
        validate_snapshot_allocations(regions, reservations, heaps, state_fields[crt_heap_field], aligned_blocks);
        if (restore_loader) {
            const auto allocated = [&](U32 address, std::size_t size) {
                const auto region = std::ranges::lower_bound(regions, address, {}, &Memory::SnapshotRegion::base);
                return region!=regions.end() && region->base==address && region->size==size &&
                    region->committed_count==(std::size_t(region->size)+Memory::PAGE-1)/Memory::PAGE;
            };
            for (const auto& [name,module] : loader_records) {
                (void)name;
                if (module.image_size && !allocated(module.handle,module.image_size)) invalid_loader();
            }
            for (const auto& item : restored_static_tls) {
                if (item.startup) continue;
                const auto& block=item.blocks_by_thread.at(1);
                const auto vector=word(options.teb+0x2c);
                const auto tls_index=deferred_static_tls_.at(item.module).index;
                const auto allocation_size=std::max<std::size_t>(item.initial.size(),1);
                const auto rounded_size=(allocation_size+Memory::PAGE-1)/Memory::PAGE*Memory::PAGE;
                if (!vector || !*vector || !allocated(*vector,2*Memory::PAGE) ||
                    !allocated(block.address,rounded_size) || block.address==*vector ||
                    block.address==options.teb || block.address==options.stack_base || block.address==image_base ||
                    reservations.contains(block.address) || heaps.contains(block.address) ||
                    std::ranges::any_of(loader_records, [&](const auto& entry) {
                        return entry.second.image_size && entry.second.handle==block.address;
                    }) ||
                    std::uint64_t(*vector)+item.slot*4!=block.slot_address ||
                    word(block.slot_address)!=block.address || word(tls_index)!=item.slot)
                    invalid_loader();
            }
        }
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
    w.vectored_exceptions=std::move(restored_exceptions);
    w.vectored_continues=std::move(restored_continues);
    if (extended) {
        w.stdin_handle=standard_handles[0];
        w.stdout_handle=standard_handles[1];
        w.stderr_handle=standard_handles[2];
        next_thread_id_=restored_next_thread;
        w.critical_sections=std::move(restored_critical_sections);
        std::unique_lock fast_lock(fast_cs_mu_);
        fast_cs_map_=std::move(restored_fast_sections);
    }
    fls_callbacks_=std::move(restored_callbacks);
    fls_threads_=std::move(restored_fls_threads);
    next_fls_slot_=restored_fls_slot;
    next_fls_thread_order_=restored_fls_order;
    if (restore_loader) {
        std::erase_if(modules_, [](const auto& item) { return !item.second.image_size; });
        for (auto& [name, saved] : loader_records) {
            if (!saved.image_size) continue;
            auto& module=modules_.at(name);
            module.references=saved.references;
            module.pinned=saved.pinned;
            module.visible=saved.visible;
            module.thread_notifications=saved.thread_notifications;
            module.forward_dependencies=std::move(saved.forward_dependencies);
        }
        std::erase_if(loader_records, [](const auto& item) { return item.second.image_size != 0; });
        modules_.merge(loader_records);
        next_module_=next_module;
        attached_lifted_modules_=std::move(attached);
        static_tls_=std::move(restored_static_tls);
    }
    main_slot_.context = cpu;
    main_slot_.last_error = last_error;
    main_slot_.tls = std::move(main_tls);
}

} // namespace wr
