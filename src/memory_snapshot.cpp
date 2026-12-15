#include "win2win/memory.hpp"
#include "snapshot_checksum.hpp"
#include <algorithm>
#include <deque>
#include <iterator>
#include <fstream>

namespace wr {
void Memory::save_snapshot(std::ostream& out) {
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
            if (perms & Read) {
                const auto length = std::min(PAGE, r.size - std::size_t(idx) * PAGE);
                out.write(reinterpret_cast<const char*>(p.bytes()), length);
                out.write(kZeroPage.data(), PAGE - length);
            } else {
                out.write(kZeroPage.data(), PAGE);
            }
        }
    }
    if(!out)throw std::runtime_error("failed writing memory snapshot");
}
void Memory::save_snapshot(const std::filesystem::path& path) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) throw std::runtime_error("cannot open snapshot for writing: " + path.string());
    detail::SnapshotChecksumBuffer checksummed(*file.rdbuf());
    std::ostream out(&checksummed);
    out.write("W2WSNAP2", 8);
    save_snapshot(out);
    const auto checksum = checksummed.checksum();
    file.write(reinterpret_cast<const char*>(&checksum), sizeof(checksum));
    file.close();
    if (!file) throw std::runtime_error("failed writing memory snapshot: " + path.string());
}
void Memory::load_snapshot(std::istream& in) {
    load_snapshot(in, [](auto) {});
}
void Memory::load_snapshot(std::istream& in,
                           const std::function<void(std::span<const SnapshotRegion>)>& validate) {
    load_snapshot_validated(in, [&](auto regions, const auto&) { validate(regions); });
}

void Memory::load_snapshot_validated(std::istream& in,
    const std::function<void(std::span<const SnapshotRegion>, const SnapshotWordReader&)>& validate) {
    auto guard = lock();
    char magic[8]{};
    in.read(magic, sizeof(magic));
    if (!in || std::memcmp(magic, "W2WSNAP1", sizeof(magic)) != 0) {
        throw std::runtime_error("invalid Win2Win snapshot header");
    }

    const auto read_word = [&in] {
        U32 value{};
        if (!in.read(reinterpret_cast<char*>(&value), sizeof(value))) {
            throw std::runtime_error("truncated Win2Win snapshot metadata");
        }
        return value;
    };
    struct SnapshotPage {
        U32 index, permissions;
        std::array<std::uint8_t, PAGE> data;
    };

    // Validate the serialized layout before changing the current mappings.
    // Grow staging storage only as records are read from the stream.
    std::vector<SnapshotRegion> regions;
    std::deque<SnapshotPage> pages;
    std::vector<std::size_t> page_offsets;
    std::uint64_t previous_end = 0;
    const U32 region_count = read_word();
    for (U32 ri = 0; ri < region_count; ++ri) {
        const SnapshotRegion region{read_word(), read_word(), read_word(), read_word()};
        const auto end = std::uint64_t(region.base) + region.size;
        const auto page_count = (std::size_t(region.size) + PAGE - 1) / PAGE;
        if (region.size == 0 || region.size > MAX_RESERVATION_SIZE || region.base < previous_end
            || end > 0x100000000ull || region.committed_count > page_count) {
            throw std::runtime_error("invalid Win2Win snapshot region");
        }
        regions.push_back(region);
        page_offsets.push_back(pages.size());
        previous_end = end;

        U32 next_index = 0;
        for (U32 ci = 0; ci < region.committed_count; ++ci) {
            const U32 index = read_word();
            const U32 permissions = read_word();
            if (index < next_index || index >= page_count) {
                throw std::runtime_error("invalid Win2Win snapshot page index");
            }
            auto& page = pages.emplace_back();
            page.index = index;
            page.permissions = permissions;
            if (!in.read(reinterpret_cast<char*>(page.data.data()), PAGE)) {
                throw std::runtime_error("truncated Win2Win snapshot page");
            }
            next_index = index + 1;
        }
    }

    const SnapshotWordReader staged_word = [&](U32 address) -> std::optional<U32> {
        if (address & 3u) return {};
        const auto upper = std::ranges::upper_bound(regions, address, {}, &SnapshotRegion::base);
        if (upper == regions.begin()) return {};
        const auto region = std::prev(upper);
        const auto offset = address - region->base;
        if (std::uint64_t(offset) + sizeof(U32) > region->size) return {};
        const U32 index = offset / PAGE;
        const auto start = pages.begin() + page_offsets[std::size_t(region - regions.begin())];
        const auto end = start + region->committed_count;
        const auto page = std::ranges::lower_bound(start, end, index, {}, &SnapshotPage::index);
        if (page == end || page->index != index || !(page->permissions & Read)) return {};
        U32 value;
        std::memcpy(&value, page->data.data() + offset % PAGE, sizeof(value));
        return value;
    };
    validate(regions, staged_word);
    while (!regions_.empty()) {
        release(regions_.begin()->first);
    }
    for (const auto& region : regions) {
        reserve(region.base, region.size, region.allocation_permissions);
        for (U32 ci = 0; ci < region.committed_count; ++ci) {
            const auto& page = pages.front();
            const auto offset = page.index * U32(PAGE);
            const auto va = region.base + offset;
            const auto length = std::min(PAGE, std::size_t(region.size) - offset);
            commit(va, length, Read | Write);
            initialize(va, std::span(page.data).first(length));
            if (page.permissions != (Read | Write)) {
                protect(va, length, page.permissions);
            }
            pages.pop_front();
        }
    }
    bump_exec_epoch();
}
void Memory::load_snapshot(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open snapshot for reading: " + path.string());
    char magic[8]{};
    if (!in.read(magic, sizeof(magic))) throw std::runtime_error("invalid Win2Win snapshot header");
    if (std::memcmp(magic, "W2WSNAP2", sizeof(magic)) != 0) {
        in.seekg(0);
        load_snapshot(in);
        return;
    }
    const auto header_crc = crc32(0, std::span(reinterpret_cast<const std::uint8_t*>(magic), sizeof(magic)));
    detail::SnapshotChecksumBuffer checksummed(*in.rdbuf(), header_crc);
    std::istream checked_input(&checksummed);
    load_snapshot(checked_input, [&](auto) {
        if (!detail::verify_snapshot_checksum(in, checksummed.checksum()))
            throw std::runtime_error("invalid Win2Win memory snapshot checksum or trailer");
    });
}

} // namespace wr
