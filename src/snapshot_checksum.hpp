#pragma once
#include "win2win/hash.hpp"
#include <istream>
#include <streambuf>

namespace wr::detail {
// The snapshot serializers use bulk unformatted reads and writes.
class SnapshotChecksumBuffer final : public std::streambuf {
public:
    explicit SnapshotChecksumBuffer(std::streambuf& file, std::uint32_t initial = 0)
        : file_(file), crc_(initial) {}

    std::uint32_t checksum() const { return crc_; }

private:
    std::streamsize xsgetn(char* bytes, std::streamsize size) override {
        const auto count = file_.sgetn(bytes, size);
        update(bytes, count);
        return count;
    }

    std::streamsize xsputn(const char* bytes, std::streamsize size) override {
        const auto count = file_.sputn(bytes, size);
        update(bytes, count);
        return count;
    }

    void update(const char* bytes, std::streamsize size) {
        if (size > 0)
            crc_ = crc32(crc_, std::span(reinterpret_cast<const std::uint8_t*>(bytes),
                                         static_cast<std::size_t>(size)));
    }

    std::streambuf& file_;
    std::uint32_t crc_;
};

inline bool verify_snapshot_checksum(std::istream& raw, std::uint32_t checksum) {
    std::uint32_t expected{};
    return raw.read(reinterpret_cast<char*>(&expected), sizeof(expected)) &&
        expected == checksum && raw.peek() == std::char_traits<char>::eof() && !raw.bad();
}
}
