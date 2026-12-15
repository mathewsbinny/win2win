#include "win32_crt.hpp"
#include "win32_crt_stream.hpp"
#include "process_exceptions.hpp"
#include "win32_sync.hpp"
#include "win32_common.hpp"
#include "win2win/x87.hpp"
#include "win2win/hash.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <clocale>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <io.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

extern "C" void wr_x87_217_r243(void*, void*, wr::U32*);
extern "C" void wr_x87_217_r250(void*, void*, wr::U32*);
extern "C" void wr_x87_221_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_221_m3(void*, void*, wr::U32*);

namespace wr {
constexpr U32 crt_invalid_parameter_status = 0xc000000du;

U32 crt_invalid_parameter(Process& process, U32 error) {
    process.memory.store(process.guest_errno_address(), error, 32);
    if (const U32 handler = process.state().crt_invalid_parameter_handler) {
        // The release x86 VC80 runtime passes no diagnostic strings.
        const std::array<U32, 5> arguments{};
        (void)process.callback(handler, arguments, false);
    } else {
        process.exit(crt_invalid_parameter_status, false);
    }
    return error;
}

void crt_stream_error(Process& process, int error) {
    if (error) process.memory.store(process.guest_errno_address(), U32(error), 32);
}

namespace {
using detail::crt_get_stream_byte;
using detail::crt_stream;
using detail::crt_sync_stream_record;


#ifdef _WIN32
HANDLE file_handle(const Win32State::File& f) {
    if(f.pipe)return f.pipe->host.get();
    return reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(f.stream.get())));
}
#endif

U32 crt_heap(Process& p) {
    auto& heap=p.state().crt_heap;
    if(!heap)heap=heap_create(p,0,0,0);
    return heap;
}
U32 crt_allocate(Process& p,U32 size) {
    // Owned allocations start on newly committed, zero-initialized pages.
    return heap_allocate(p,crt_heap(p),0,size);
}
U32 crt_reallocate(Process& p,U32 pointer,U32 size,bool clear=false) {
    if(!pointer)return crt_allocate(p,size);
    if(!size){(void)heap_free(p,crt_heap(p),0,pointer);return 0;}
    return heap_reallocate(p,crt_heap(p),clear?8u:0u,pointer,size);
}

std::vector<std::string> parse_crt_command_line(std::string_view line, const std::string& image_name) {
    line = line.substr(0, line.find('\0'));
    if (line.empty()) return {image_name};

    const auto separator = [](char value) { return value == ' ' || value == '\t'; };
    std::size_t cursor = 0;
    bool quoted = false;
    std::vector<std::string> arguments(1);
    // The executable token has its own rules. Quotes shield spaces, and
    // backslashes are literal throughout this token.
    while (cursor < line.size() && (quoted || !separator(line[cursor]))) {
        const char value = line[cursor++];
        if (value == '"') quoted = !quoted;
        else arguments.front().push_back(value);
    }
    while (cursor < line.size()) {
        while (cursor < line.size() && separator(line[cursor])) ++cursor;
        if (cursor == line.size()) break;
        auto& argument = arguments.emplace_back();
        quoted = false;
        while (cursor < line.size() && (quoted || !separator(line[cursor]))) {
            const auto start = cursor;
            while (cursor < line.size() && line[cursor] == '\\') ++cursor;
            const auto slashes = cursor - start;
            if (cursor == line.size() || line[cursor] != '"') {
                argument.append(slashes, '\\');
                if (cursor < line.size() && (quoted || !separator(line[cursor])))
                    argument.push_back(line[cursor++]);
                continue;
            }

            argument.append(slashes / 2, '\\');
            ++cursor;
            if (slashes % 2) argument.push_back('"');
            else if (quoted && cursor < line.size() && line[cursor] == '"') {
                argument.push_back('"');
                ++cursor;
            } else quoted = !quoted;
        }
    }
    return arguments;
}

U32 crt_environment_entry(Process& process,const std::u16string& name,Win32State::CrtEnvironmentEntry& entry) {
    if(!entry.address)
        entry.address=process.put_string(environment_narrow(name+u'='+entry.value,1252));
    return entry.address;
}

void refresh_crt_environment(Process& process) {
    auto& state=process.state();
    std::vector<U32> pointers;
    pointers.reserve(state.crt_environment.size()+1);
    for(auto& [name,entry]:state.crt_environment)
        pointers.push_back(crt_environment_entry(process,name,entry));
    pointers.push_back(0);

    const auto prior=state.crt_environment_table;
    if(pointers.size()>state.crt_environment_capacity) {
        const auto capacity=std::max(pointers.size(),std::size_t(state.crt_environment_capacity)*2);
        if(capacity>16*1024*1024/sizeof(U32))
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT environment table exceeds guest storage limit");
        state.crt_environment_table=process.allocate_bytes(capacity*sizeof(U32));
        state.crt_environment_capacity=U32(capacity);
    }
    for(U32 i=0;i<pointers.size();++i)
        process.memory.store(state.crt_environment_table+i*4,pointers[i],32);
    process.memory.store(state.crt_environ_data,state.crt_environment_table,32);
    if(prior && prior!=state.crt_environment_table)process.memory.release(prior);
}

U32 crt_getenv(Process& process) {
    const auto pointer=arg(process,0);
    if(!pointer) {
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    const auto name=guest_text(process,pointer,false,32768);
    auto& variables=process.state().crt_environment;
    const auto found=variables.find(name);
    if(found==variables.end())return 0;
    const auto entry=crt_environment_entry(process,found->first,found->second);
    return entry+U32(environment_narrow(found->first,1252).size()+1);
}

U32 crt_putenv(Process& process,bool secure) {
    const auto input=arg(process,0),value_pointer=secure?arg(process,1):0;
    if(!input || (secure && !value_pointer)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return secure?U32(EINVAL):UINT32_MAX;
    }
    auto assignment=guest_text(process,input,false,32768);
    if(secure)assignment+=u'='+guest_text(process,value_pointer,false,32768);
    const auto equals=assignment.find(u'=');
    if(equals==0 || equals==std::u16string::npos) {
        process.memory.store(process.guest_errno_address(),EINVAL,32);
        return secure?U32(EINVAL):UINT32_MAX;
    }

    const auto name=assignment.substr(0,equals);
    auto value=assignment.substr(equals+1);
    auto& state=process.state();
    const auto found=state.crt_environment.find(name);
    const auto prior=found==state.crt_environment.end()?0u:found->second.address;
    if(value.empty()) {
        // VC80 leaves a Win32-only variable alone if the CRT has no entry.
        if(found==state.crt_environment.end())return 0;
        state.crt_environment.erase(found);
        state.environment.erase(name);
    } else {
        state.environment.insert_or_assign(name,value);
        state.crt_environment.insert_or_assign(name,Win32State::CrtEnvironmentEntry{std::move(value)});
    }
    if(state.crt_environ_data)refresh_crt_environment(process);
    if(prior)process.memory.release(prior);
    return 0;
}

void ensure_mainargs(Process& process) {
    auto& state=process.state();
    constexpr std::size_t max_size=16*1024*1024;
    const auto line_address=process.memory.load(state.crt_command_line_data,32);
    auto line=line_address?process.read_string(line_address,max_size):std::string{};
    if(state.crt_environ_data && line==state.crt_parsed_command_line)return;
    const auto arguments=parse_crt_command_line(line,process.options.image_name);

    constexpr U32 slot_size=4;
    const auto strings_offset=(arguments.size()+1)*slot_size;
    auto size=strings_offset;
    for(const auto& value:arguments) {
        if(size>=max_size || value.size()>=max_size-size)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT startup arguments exceed guest storage limit");
        size+=value.size()+1;
    }
    // VC80 leaves earlier argv snapshots readable after parsing a new command line.
    const auto base=process.allocate_bytes(size);
    auto address=base+U32(strings_offset);
    auto table=base;
    for(const auto& value:arguments) {
        process.memory.store(table,address,32);
        process.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(value.c_str()),value.size()+1));
        table+=slot_size;
        address+=U32(value.size()+1);
    }
    process.memory.store(table,0,32);
    if(!state.crt_environ_data) {
        state.crt_environ_data=process.allocate_bytes(slot_size);
        refresh_crt_environment(process);
    }
    process.memory.store(state.crt_argc_data,U32(arguments.size()),32);
    process.memory.store(state.crt_argv_data,base,32);
    state.crt_parsed_command_line=std::move(line);
}

constexpr U32 crt_ascii_lower(U32 value) {
    return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
}

constexpr U32 crt_ascii_upper(U32 value) {
    return value >= 'a' && value <= 'z' ? value - ('a' - 'A') : value;
}

U32 compare_crt_case(Process& process, unsigned width, bool bounded) {
    const U32 left = process.argument(0), right = process.argument(1);
    const auto count = bounded ? std::uint64_t(process.argument(2)) : (1ull << 32);
    for (std::uint64_t index = 0; index < count; ++index) {
        const auto offset = index * (width / 8);
        const auto first = crt_ascii_lower(process.memory.load(crt_string_address(left, offset), width));
        const auto second = crt_ascii_lower(process.memory.load(crt_string_address(right, offset), width));
        if (first != second) {
            // The VC8 x86 bounded narrow routine returns a normalized result.
            if (bounded && width == 8) return first < second ? U32(-1) : 1u;
            return first - second;
        }
        if (!first) return 0;
    }
    return 0;
}

U32 change_crt_case(Process& process, unsigned width, bool uppercase) {
    const U32 base = process.argument(0);
    for (std::uint64_t offset = 0;; offset += width / 8) {
        const U32 address = crt_string_address(base, offset);
        const auto value = process.memory.load(address, width);
        if (!value) return base;
        const auto mapped = uppercase ? crt_ascii_upper(value) : crt_ascii_lower(value);
        if (mapped != value) process.memory.store(address, mapped, width);
    }
}

void crt_aligned_free(Process& process, U32 pointer) {
    if (!pointer) return;
    auto& blocks = process.state().crt_aligned_blocks;
    const auto block = blocks.find(pointer);
    if (block == blocks.end())
        throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
    (void)heap_free(process, crt_heap(process), 0, block->second.base);
    blocks.erase(block);
}

U32 crt_aligned_reallocate(Process& process, U32 pointer, U32 size, U32 alignment, U32 offset,
                           bool clear = false) {
    if (pointer && !size) {
        crt_aligned_free(process, pointer);
        return 0;
    }
    if ((alignment & (alignment - 1)) || (offset && offset >= size)) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    // VC80 accepts zero alignment and rounds small alignments up to a pointer.
    alignment = std::max(alignment, U32(sizeof(U32)));
    const U32 mask = alignment - 1;
    const auto footprint = std::uint64_t(std::max(size, 1u)) + mask + sizeof(U32);
    const auto out_of_memory = [&] {
        process.memory.store(process.guest_errno_address(), ENOMEM, 32);
        return 0u;
    };
    if (footprint > guest_heap_max_block_size) return out_of_memory();

    auto& blocks = process.state().crt_aligned_blocks;
    auto previous = blocks.end();
    if (pointer) {
        previous = blocks.find(pointer);
        if (previous == blocks.end())
            throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
        const auto base = previous->second.base;
        const auto required = std::uint64_t(pointer - base) + size;
        if (((std::uint64_t(pointer) + offset) & mask) == 0 && required <= guest_heap_max_block_size) {
            const auto last_error = process.last_error;
            // A slab reservation contains many independent heap blocks.
            if (heap_reallocate(process, crt_heap(process), 0x10u, base, U32(required))) {
                if (clear && size > previous->second.size)
                    process.memory.fill(pointer + previous->second.size, size - previous->second.size, 0);
                previous->second.size = size;
                return pointer;
            }
            process.set_error(last_error);
        }
    }

    const U32 base = crt_allocate(process, U32(footprint));
    if (!base) return out_of_memory();
    // Keep the aligned result distinct from the base owned by the CRT heap.
    const auto start = std::uint64_t(base) + sizeof(U32) + offset;
    const U32 aligned = U32(((start + mask) & ~std::uint64_t(mask)) - offset);
    try {
        const auto preserved = previous == blocks.end() ? 0u : std::min(size, previous->second.size);
        if (preserved) process.memory.move_bytes(aligned, pointer, preserved);
        if (clear && preserved < size) process.memory.fill(aligned + preserved, size - preserved, 0);
        blocks.emplace(aligned, Win32State::CrtAlignedBlock{base, size});
    } catch (...) {
        (void)heap_free(process, crt_heap(process), 0, base);
        throw;
    }
    if (previous != blocks.end()) crt_aligned_free(process, pointer);
    return aligned;
}

U32 crt_aligned_recalloc(Process& process, U32 offset) {
    const auto total = std::uint64_t(process.argument(1)) * process.argument(2);
    if (total > UINT32_MAX) {
        process.memory.store(process.guest_errno_address(), ENOMEM, 32);
        return 0;
    }
    return crt_aligned_reallocate(process, process.argument(0), U32(total),
                                   process.argument(3), offset, true);
}

U32 crt_aligned_size(Process& process, U32 pointer) {
    if (!pointer) {
        (void)crt_invalid_parameter(process, EINVAL);
        return UINT32_MAX;
    }
    const auto& blocks = process.state().crt_aligned_blocks;
    const auto block = blocks.find(pointer);
    if (block == blocks.end())
        throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
    return block->second.size;
}

U32 crt_secure_memory_copy(Process& process, bool move) {
    const U32 destination = process.argument(0), capacity = process.argument(1);
    const U32 source = process.argument(2), count = process.argument(3);
    if (!count) return 0;
    if (!destination) return crt_invalid_parameter(process, EINVAL);
    if (!source || count > capacity) {
        if (!move && capacity) process.memory.fill(destination, capacity, 0);
        return crt_invalid_parameter(process, source ? ERANGE : EINVAL);
    }
    process.memory.move_bytes(destination, source, count);
    return 0;
}

enum class CrtSecureString { copy, append, limited };

U32 crt_secure_string_copy(Process& process, CrtSecureString mode) {
    const U32 destination = process.argument(0), capacity = process.argument(1);
    const U32 source = process.argument(2);
    const bool limited = mode == CrtSecureString::limited;
    const U32 count = limited ? process.argument(3) : UINT32_MAX;
    if (limited && !count && !destination && !capacity) return 0;
    if (!destination || !capacity) return crt_invalid_parameter(process, EINVAL);
    if (limited && !count) {
        process.memory.store(destination, 0, 8);
        return 0;
    }
    const auto reset = [&](U32 error) {
        process.memory.store(destination, 0, 8);
        return crt_invalid_parameter(process, error);
    };
    if (!source) return reset(EINVAL);

    const U32 prefix = mode == CrtSecureString::append
        ? process.memory.c_string_length(destination, capacity) : 0;
    if (prefix == capacity) return reset(EINVAL);
    const U32 available = capacity - prefix;
    const U32 output = crt_string_address(destination, prefix);
    const U32 length = process.memory.c_string_length(source, std::min(count, available));
    const bool truncate = limited && count == UINT32_MAX;
    if (length == available && !truncate) {
        // VC80 fills the remaining space before clearing the initial byte.
        process.memory.move_bytes(output, source, length);
        return reset(ERANGE);
    }
    const bool truncated = length == available;
    const U32 copied = truncated ? length - 1 : length;
    process.memory.check(output, std::size_t(copied) + 1, Memory::Write);
    process.memory.move_bytes(output, source, copied);
    process.memory.store(crt_string_address(output, copied), 0, 8);
    constexpr U32 crt_string_truncated = 80;
    return truncated ? crt_string_truncated : 0;
}

#include "crt_multibyte_compat.hpp"
#include "crt_fp_control.hpp"
#include "crt_qsort.hpp"
#include "msvcp80_string.hpp"
#include "crt_nonlocal.hpp"
#include "crt_fatal.hpp"
#include "msvcr80_exception.hpp"

U32 crt_strtok(Process& process) {
    auto& cursor = process.guest_thread_settings(guest_thread_handle)->crt_token_cursor;
    const auto input = process.argument(0), delimiters = process.argument(1);
    std::array<bool, 256> separators{};
    auto& memory = process.memory;
    for (std::uint64_t i = 0;; ++i) {
        const auto byte = memory.load(crt_string_address(delimiters, i), 8);
        if (!byte) break;
        separators[byte] = true;
    }
    const auto base = input ? input : cursor;
    std::uint64_t offset = 0;
    auto byte = memory.load(base, 8);
    while (separators[byte])
        byte = memory.load(crt_string_address(base, ++offset), 8);
    const auto token = crt_string_address(base, offset);
    if (!byte) {
        cursor = token;
        return 0;
    }
    do {
        byte = memory.load(crt_string_address(base, ++offset), 8);
    } while (byte && !separators[byte]);

    const auto end = crt_string_address(base, offset);
    if (byte) {
        const auto next = crt_string_address(base, offset + 1);
        memory.store(end, 0, 8);
        cursor = next;
    } else cursor = end;
    return token;
}

constexpr unsigned crt_integer_digit(U32 value) {
    if (value >= '0' && value <= '9') return value - '0';
    value = crt_ascii_lower(value);
    return value >= 'a' && value <= 'z' ? value - 'a' + 10 : 36;
}

template<class Integer>
std::make_unsigned_t<Integer> parse_crt_integer(Process& process, U32 radix, U32 end_pointer) {
    using Unsigned = std::make_unsigned_t<Integer>;
    const U32 input = process.argument(0);
    if (end_pointer) process.memory.check(end_pointer, sizeof(U32), Memory::Write);
    const auto write_end = [&](U32 end) {
        if (end_pointer) process.memory.store(end_pointer, end, 32);
    };
    if (!input || (radix != 0 && (radix < 2 || radix > 36))) {
        write_end(input);
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }

    std::uint64_t offset = 0;
    const auto byte = [&](std::uint64_t index) {
        return process.memory.load(crt_string_address(input, index), 8);
    };
    U32 character = byte(offset);
    while (character == ' ' || (character >= 9 && character <= 13)) character = byte(++offset);
    const bool negative = character == '-';
    if (negative || character == '+') character = byte(++offset);

    if ((radix == 0 || radix == 16) && character == '0' && crt_ascii_lower(byte(offset + 1)) == 'x') {
        radix = 16;
        offset += 2;
        character = byte(offset);
    } else if (radix == 0) {
        radix = character == '0' ? 8 : 10;
    }

    const auto digits_start = offset;
    Unsigned limit = static_cast<Unsigned>(std::numeric_limits<Integer>::max());
    if constexpr (std::is_signed_v<Integer>) {
        if (negative) ++limit;
    }
    const auto quotient = limit / radix;
    const auto remainder = limit % radix;
    Unsigned result = 0;
    bool overflow = false;
    for (auto digit = crt_integer_digit(character); digit < radix;
         digit = crt_integer_digit(byte(++offset))) {
        if (!overflow) {
            overflow = result > quotient || (result == quotient && digit > remainder);
            if (!overflow) result = result * radix + digit;
        }
    }
    write_end(offset == digits_start ? input : crt_string_address(input, offset));
    if (overflow) {
        process.memory.store(process.guest_errno_address(), ERANGE, 32);
        // VC8 negates the saturated magnitude even for unsigned overflow.
        result = limit;
    }
    return negative ? Unsigned(0) - result : result;
}

enum class CrtFormatNumber { signed32, unsigned32, signed64, unsigned64 };

U32 crt_format_integer(Process& process, CrtFormatNumber type, bool wide, bool secure) {
    const bool large = type == CrtFormatNumber::signed64 || type == CrtFormatNumber::unsigned64;
    const unsigned buffer_arg = large ? 2 : 1;
    const U32 destination = process.argument(buffer_arg);
    const U32 capacity = secure ? process.argument(buffer_arg + 1) : UINT32_MAX;
    const U32 radix = process.argument(buffer_arg + (secure ? 2 : 1));
    const unsigned width = wide ? 16 : 8;
    if (!destination || !capacity) {
        const U32 error = crt_invalid_parameter(process, EINVAL);
        return secure ? error : 0;
    }
    if (radix < 2 || radix > 36) {
        if (secure) process.memory.store(destination, 0, width);
        const U32 error = crt_invalid_parameter(process, EINVAL);
        return secure ? error : 0;
    }

    auto value = std::uint64_t(process.argument(0));
    if (large) value |= std::uint64_t(process.argument(1)) << 32;
    const bool negative = radix == 10 &&
        ((type == CrtFormatNumber::signed32 && (value & (UINT64_C(1) << 31))) ||
         (type == CrtFormatNumber::signed64 && (value & (UINT64_C(1) << 63))));
    if (negative) value = large ? UINT64_C(0) - value : U32(0) - U32(value);

    std::array<char, 66> digits{};
    U32 length = 0;
    if (negative) digits[length++] = '-';
    const U32 first = length;
    constexpr std::string_view alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
    do {
        digits[length++] = alphabet[value % radix];
        value /= radix;
    } while (value);

    const bool short_buffer = length >= capacity;
    const U32 count = short_buffer ? capacity : length + 1;
    // VC80 writes in reverse digit order before detecting a short buffer.
    // On that error it clears the first code unit and leaves the partial digits.
    if (!short_buffer) std::reverse(digits.begin() + first, digits.begin() + length);
    process.memory.check(destination, std::size_t(count) * (width / 8), Memory::Write);
    for (U32 i = 0; i < count; ++i)
        process.memory.store(destination + i * (width / 8), U32(digits[i]), width);
    if (short_buffer) {
        process.memory.store(destination, 0, width);
        return crt_invalid_parameter(process, ERANGE);
    }
    return secure ? 0 : destination;
}

U32 crt_return_integer64(Process& process, std::uint64_t value) {
    process.cpu.r[EDX] = U32(value >> 32);
    return U32(value);
}

enum class CrtMath {
    acos, asin, atan, atan2, cos, exp, fmod, log, log10, pow, sin, sqrt, tan
};

struct CrtMathResult {
    double value;
    U32 error{};
    std::uint16_t exceptions{};
};

constexpr std::uint16_t x87_invalid = 0x01;
constexpr std::uint16_t x87_overflow = 0x08;
constexpr std::uint16_t x87_underflow = 0x10;
constexpr std::uint16_t x87_precision = 0x20;

CrtMathResult crt_double_math(CrtMath operation, double left, double right) {
    constexpr double indefinite = std::bit_cast<double>(UINT64_C(0xfff8000000000000));
    if (std::isnan(left)) return {left, EDOM};
    if (std::isnan(right)) return {right, EDOM};

    switch (operation) {
    case CrtMath::acos:
    case CrtMath::asin:
        if (std::abs(left) > 1) return {indefinite, EDOM};
        return {operation == CrtMath::acos ? std::acos(left) : std::asin(left)};
    case CrtMath::atan:
        return {std::atan(left), 0, std::isinf(left) ? x87_precision : std::uint16_t{}};
    case CrtMath::cos:
    case CrtMath::sin:
    case CrtMath::tan:
        if (std::isinf(left)) return {indefinite, EDOM, x87_invalid};
        // Use the host's double-precision argument reduction.
        if (operation == CrtMath::cos) return {std::cos(left)};
        return {operation == CrtMath::sin ? std::sin(left) : std::tan(left)};
    case CrtMath::exp: {
        const double value = std::exp(left);
        if (std::isfinite(left)) {
            if (std::isinf(value)) return {value, ERANGE, x87_overflow | x87_precision};
            if (value < std::numeric_limits<double>::min())
                return {value, 0, x87_underflow | x87_precision};
        }
        return {value};
    }
    case CrtMath::fmod:
        if (!right || std::isinf(left) || std::isinf(right))
            return {indefinite, EDOM, x87_invalid};
        return {std::fmod(left, right)};
    case CrtMath::log:
    case CrtMath::log10:
        if (left < 0) return {indefinite, EDOM};
        if (!left) return {-std::numeric_limits<double>::infinity(), ERANGE};
        return {operation == CrtMath::log ? std::log(left) : std::log10(left)};
    case CrtMath::pow: {
        const double value = std::pow(left, right);
        if (std::isnan(value)) return {indefinite, EDOM};
        if (std::isinf(value) && std::isfinite(left) && std::isfinite(right))
            return {value, ERANGE};
        return {value};
    }
    default:
        throw std::logic_error("CRT operation requires the native x87 stack");
    }
}

bool crt_x87_result_is_nan(const FpState& fp) {
    // FXSAVE places the logical ST(0) significand and exponent at 32 and 40.
    return (fp.get16(40) & 0x7fffu) == 0x7fffu &&
           (fp.get64(32) & UINT64_C(0x7fffffffffffffff)) != 0;
}

U32 crt_ci_math(Process& process, CrtMath operation) {
    auto cpu = process.cpu;
    U32 error = 0;
    if (operation == CrtMath::atan2 || operation == CrtMath::sqrt) {
        if (operation == CrtMath::atan2)
            x87_execute(cpu, wr_x87_217_r243, nullptr, 0x1f3); // FPATAN
        else
            x87_execute(cpu, wr_x87_217_r250, nullptr, 0x1fa); // FSQRT
        if (crt_x87_result_is_nan(cpu.fp)) error = EDOM;
    } else {
        alignas(16) double right = 0;
        x87_execute(cpu, wr_x87_221_m3, &right, 0x518); // FSTP m64real
        alignas(16) double left = right;
        if (operation == CrtMath::fmod || operation == CrtMath::pow)
            x87_execute(cpu, wr_x87_221_m3, &left, 0x518);
        auto result = crt_double_math(operation, left, right);
        if (result.exceptions & ~cpu.fp.get16(0))
            throw GuestFault(FaultKind::floating, cpu.eip, "unmasked CRT math exception");
        cpu.fp.put16(2, std::uint16_t(cpu.fp.get16(2) | result.exceptions));
        x87_execute(cpu, wr_x87_221_m0, &result.value, 0x500); // FLD m64real
        error = result.error;
    }
    if (error) process.memory.store(process.guest_errno_address(), error, 32);
    process.cpu.fp = cpu.fp;
    return 0;
}

enum class CrtRound { ceil, floor, split };

U32 crt_round(Process& process, CrtRound operation) {
    const auto input=std::uint64_t(arg(process,0)) | (std::uint64_t(arg(process,1))<<32);
    constexpr std::uint64_t sign_bit=UINT64_C(0x8000000000000000);
    constexpr std::uint64_t quiet_bit=UINT64_C(0x0008000000000000);
    constexpr std::uint64_t fraction_mask=UINT64_C(0x000fffffffffffff);
    constexpr std::uint64_t one=UINT64_C(0x3ff0000000000000);
    const auto sign=input & sign_bit;
    const auto exponent=unsigned((input >> 52) & 0x7ffu);
    const auto fraction=input & fraction_mask;
    auto integer=input;
    auto remainder=sign;
    auto cpu=process.cpu;

    const bool nan=exponent==0x7ffu && fraction;
    if(nan) {
        if(!(fraction & quiet_bit)) {
            if(!(cpu.fp.get16(0) & x87_invalid))
                throw GuestFault(FaultKind::floating,cpu.eip,"unmasked CRT rounding exception");
            cpu.fp.put16(2,std::uint16_t(cpu.fp.get16(2) | x87_invalid));
        }
        integer=remainder=input | quiet_bit;
    } else if(exponent<1023) {
        integer=sign;
        remainder=input;
        if(input!=sign && (operation==CrtRound::ceil ? !sign : operation==CrtRound::floor && sign))
            integer=sign | one;
    } else if(exponent<1023+52) {
        const auto step=UINT64_C(1) << (1023+52-exponent);
        integer=input & ~(step-1);
        if(integer!=input) {
            if(operation==CrtRound::split) {
                // Same-sign values within a factor of two subtract exactly.
                remainder=std::bit_cast<std::uint64_t>(
                    std::bit_cast<double>(input)-std::bit_cast<double>(integer));
            } else if(operation==CrtRound::ceil ? !sign : bool(sign)) {
                integer+=step;
            }
        }
    }

    const bool split=operation==CrtRound::split;
    alignas(16) auto value=split?remainder:integer;
    x87_execute(cpu,wr_x87_221_m0,&value,0x500); // FLD m64real
    if(split)write_u64(process.memory,arg(process,2),integer);
    if(nan)process.memory.store(process.guest_errno_address(),EDOM,32);
    process.cpu.fp=cpu.fp;
    return 0;
}

#include "crt_path_compat.hpp"

#include "crt_find_compat.hpp"

constexpr U32 crt_file_record_size = 32;
constexpr U32 crt_file_read = 0x01, crt_file_write = 0x02, crt_file_update = 0x80;

bool crt_standard_stream(Process& process, U32 token) {
    const auto base = process.state().crt_iob;
    return token >= base && token - base < 3 * crt_file_record_size &&
           (token - base) % crt_file_record_size == 0;
}

U32 crt_next_descriptor(Process& process) {
    constexpr U32 descriptor_limit=2048;
    U32 candidate=0;
    for(const auto& [fd,entry]:process.state().crt_descriptors) {
        (void)entry;
        if(fd!=candidate)break;
        ++candidate;
    }
    return candidate<descriptor_limit?candidate:UINT32_MAX;
}

void crt_write_stream_record(Process& process,U32 token,U32 mode,U32 fd=UINT32_MAX) {
    process.memory.fill(token,crt_file_record_size,0);
    process.memory.store(token+12,mode,32); // _flag
    process.memory.store(token+16,fd,32); // _file
}

struct CrtStreamMode {
    std::filesystem::path path;
    std::u16string host_mode;
    U32 flags;
    bool write;
};

std::optional<CrtStreamMode> crt_read_stream_mode(Process& process, bool wide_names) {
    const U32 name = process.argument(0), mode_address = process.argument(1);
    if (!name || !mode_address) {
        (void)crt_invalid_parameter(process, EINVAL);
        return {};
    }
    auto mode = guest_text(process, mode_address, wide_names, 16);
    if (mode.empty() || (mode[0] != u'r' && mode[0] != u'w' && mode[0] != u'a')) {
        (void)crt_invalid_parameter(process, EINVAL);
        return {};
    }
    bool update = false, specified_translation = false;
    for (const auto flag : std::u16string_view(mode).substr(1)) {
        if (flag == u'+' && !update) update = true;
        else if ((flag == u'b' || flag == u't') && !specified_translation) specified_translation = true;
        else throw GuestFault(FaultKind::unsupported, process.cpu.eip, "unsupported CRT file mode");
    }
    const bool write = mode[0] != u'r' || update;
    const auto path = guest_path(process, name, wide_names);
    if (write && !guest_path_writable(process, path)) {
        crt_stream_error(process, EACCES);
        return {};
    }
    const auto fmode = process.state().crt_fmode;
    if (!specified_translation && fmode && process.memory.load(fmode, 32) == 0x8000)
        mode.push_back(u'b');
    const U32 flags = update ? crt_file_update : write ? crt_file_write : crt_file_read;
    return CrtStreamMode{path, std::move(mode), flags, write};
}

Win32State::CrtStream::HostFile crt_open_host_stream(Process& process, const CrtStreamMode& mode) {
#ifdef _WIN32
    const std::wstring host_mode(mode.host_mode.begin(), mode.host_mode.end());
    auto* file = _wfopen(mode.path.c_str(), host_mode.c_str());
#else
    std::string host_mode(mode.host_mode.begin(), mode.host_mode.end());
    std::erase(host_mode, 't');
    auto* file = std::fopen(mode.path.c_str(), host_mode.c_str());
#endif
    if (!file) crt_stream_error(process, errno);
    return {file, &std::fclose};
}

int crt_close_host_stream(Process& process, U32 token, Win32State::CrtStream& entry) {
    errno = 0;
    int status = 0;
    if (entry.stream) status = entry.stream.get_deleter()(entry.stream.release());
    const int error = errno;
    process.state().crt_pipe_children.erase(token);
    if(entry.descriptor!=UINT32_MAX)process.state().crt_descriptors.erase(entry.descriptor);
    entry.descriptor=UINT32_MAX;
    entry.write=false;
    entry.detached=false;
    crt_write_stream_record(process,token,0);
    if (status) crt_stream_error(process, error);
    return status;
}

U32 crt_adopt_host_stream(Process& process,Win32State::CrtStream::HostFile host,U32 flags,bool write,U32 fd,U32 token=0) {
    auto& streams = process.state().crt_streams;
    auto slot=streams.find(token);
    if (!token) {
        slot = std::find_if(streams.begin(), streams.end(), [&](const auto& entry) {
            return !entry.second.stream && !entry.second.detached && !crt_standard_stream(process, entry.first);
        });
        if (slot != streams.end()) token = slot->first;
        else {
            token = owned_allocation(process, crt_file_record_size);
            if (!token) {
                crt_stream_error(process, ENOMEM);
                return 0;
            }
            try {
                slot = streams.try_emplace(token).first;
            } catch (...) {
                process.memory.release(token);
                throw;
            }
        }
    }
    process.memory.check(token,crt_file_record_size,Memory::Write);
    process.state().crt_descriptors.try_emplace(fd).first->second.stream=token;
    crt_write_stream_record(process,token,flags,fd);
    slot->second=Win32State::CrtStream{std::move(host),write,fd};
    return token;
}

U32 crt_open_stream(Process& process, bool wide_names, bool reopen = false) {
    auto& streams = process.state().crt_streams;
    const U32 token = reopen ? process.argument(2) : 0;
    const auto slot = streams.find(token);
    if(reopen && slot==streams.end()) {
        (void)crt_stream(process,token);
        return 0;
    }
    const auto mode=crt_read_stream_mode(process,wide_names);
    if(!mode)return 0;
    if(reopen)(void)crt_close_host_stream(process,token,slot->second);
    const auto fd=crt_next_descriptor(process);
    if(fd==UINT32_MAX) {
        crt_stream_error(process,EMFILE);
        return 0;
    }
    auto host=crt_open_host_stream(process,*mode);
    if(!host)return 0;
    return crt_adopt_host_stream(process,std::move(host),mode->flags,mode->write,fd,token);
}

U32 crt_close_stream(Process& process) {
    const U32 token=process.argument(0);
    const auto found=process.state().crt_streams.find(token);
    if(found!=process.state().crt_streams.end() && found->second.detached) {
        found->second.detached=false;
        crt_write_stream_record(process,token,0);
        (void)crt_invalid_parameter(process,EBADF);
        return U32(EOF);
    }
    if(!crt_stream(process,token))return U32(EOF);
    return U32(crt_close_host_stream(process,token,found->second));
}

U32 crt_flush_stream(Process& process) {
    const U32 token = process.argument(0);
    if (token) {
        auto* file = crt_stream(process, token);
        if (!file) return U32(EOF);
        errno = 0;
        const int status = std::fflush(file);
        if (status) crt_stream_error(process, errno);
        return U32(status);
    }
    U32 result = 0;
    for (auto& [address, stream] : process.state().crt_streams) {
        (void)address;
        if (!stream.stream || !stream.write) continue;
        errno = 0;
        if (std::fflush(stream.stream.get())) {
            crt_stream_error(process, errno);
            result = U32(EOF);
        }
    }
    return result;
}

U32 crt_transfer_stream(Process& process, bool write) {
    const U32 output = process.argument(0), size = process.argument(1), count = process.argument(2);
    const auto total = std::uint64_t(size) * count;
    if (!total) return 0;
    if (total > UINT32_MAX || !output) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto* file = crt_stream(process, process.argument(3));
    if (!file) return 0;
    process.memory.check(output, std::size_t(total), write ? Memory::Read : Memory::Write);
    std::array<std::uint8_t, 16384> bytes;
    std::uint64_t transferred = 0;
    errno = 0;
    while (transferred < total) {
        const auto length = std::size_t(std::min<std::uint64_t>(bytes.size(), total - transferred));
        const U32 address = output + U32(transferred);
        std::size_t done;
        if (write) {
            process.memory.copy_out(address, std::span(bytes).first(length));
            done = std::fwrite(bytes.data(), 1, length, file);
        } else {
            done = std::fread(bytes.data(), 1, length, file);
            process.memory.copy_in(address, std::span(bytes).first(done));
        }
        transferred += done;
        if (done != length) {
            if (std::ferror(file)) crt_stream_error(process, errno);
            break;
        }
    }
    // Preserve bytes from a short final element, but return only complete elements.
    crt_sync_stream_record(process, process.argument(3), file);
    return U32(transferred / size);
}

U32 crt_seek_stream(Process& process, bool extended) {
    const U32 origin = process.argument(extended ? 3 : 2);
    if (origin > 2) {
        (void)crt_invalid_parameter(process, EINVAL);
        return U32(-1);
    }
    auto* file = crt_stream(process, process.argument(0));
    if (!file) return U32(-1);
    const std::int64_t distance = extended
        ? std::bit_cast<std::int64_t>(std::uint64_t(process.argument(1)) |
                                     (std::uint64_t(process.argument(2)) << 32))
        : std::bit_cast<std::int32_t>(process.argument(1));
    errno = 0;
#ifdef _WIN32
    const int status = _fseeki64(file, distance, int(origin));
#else
    const int status = fseeko(file, distance, int(origin));
#endif
    if (status) crt_stream_error(process, errno);
    crt_sync_stream_record(process, process.argument(0), file);
    return status ? U32(-1) : 0u;
}

U32 crt_tell_stream(Process& process, bool extended) {
    std::int64_t position = -1;
    if (auto* file = crt_stream(process, process.argument(0))) {
        errno = 0;
#ifdef _WIN32
        position = _ftelli64(file);
#else
        position = ftello(file);
#endif
        if (position < 0) crt_stream_error(process, errno);
        else if (!extended && position > std::numeric_limits<std::int32_t>::max()) {
            crt_stream_error(process, EINVAL);
            position = -1;
        }
    }
    return extended ? crt_return_integer64(process, std::uint64_t(position)) : U32(position);
}

U32 crt_get_stream_line(Process& process) {
    const U32 destination = process.argument(0);
    const auto capacity = std::bit_cast<std::int32_t>(process.argument(1));
    if (!destination || capacity <= 0) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto* file = crt_stream(process, process.argument(2));
    if (!file) return 0;
    process.memory.check(destination, std::size_t(capacity), Memory::Write);
    U32 used = 0;
    while (used + 1 < U32(capacity)) {
        const auto byte = crt_get_stream_byte(process, file);
        if (byte == U32(EOF)) {
            crt_sync_stream_record(process, process.argument(2), file);
            if (!used || std::ferror(file)) return 0;
            break;
        }
        process.memory.store(destination + used++, byte, 8);
        if (byte == '\n') break;
    }
    crt_sync_stream_record(process, process.argument(2), file);
    process.memory.store(destination + used, 0, 8);
    return destination;
}

int crt_keep_host_input(std::FILE*) {
    return 0;
}

U32 crt_get_character(Process& process, U32 token) {
    if (auto* file = crt_stream(process, token)) {
        const auto result = crt_get_stream_byte(process, file);
        crt_sync_stream_record(process, token, file);
        return result;
    }
    return U32(EOF);
}

U32 crt_put_character(Process& process, U32 token) {
    if (auto* file = crt_stream(process, token)) {
        errno = 0;
        const int result = std::fputc(int(process.argument(0) & 0xffu), file);
        if (result == EOF && std::ferror(file)) crt_stream_error(process, errno);
        crt_sync_stream_record(process, token, file);
        return U32(result);
    }
    return U32(EOF);
}

#include "crt_error_compat.hpp"

#include "crt_descriptor_compat.hpp"

void install_crt_streams(Process& p, const char* crt_dll) {
    const std::array<std::uint8_t, 3 * crt_file_record_size> initial{};
    auto& state = p.state();
    state.crt_iob = p.register_data(crt_dll, "_iob", initial);
    for (U32 index = 0; index < 3; ++index) {
        const U32 token = state.crt_iob + index * crt_file_record_size;
        auto* file = index == 0 ? stdin : index == 1 ? stdout : stderr;
        // Keep the host's standard streams alive for reports and diagnostics.
        state.crt_streams.emplace(token, Win32State::CrtStream{
            {file,index==0?&crt_keep_host_input:&std::fflush},index!=0,index,true});
        state.crt_descriptors.try_emplace(index).first->second.stream=token;
        crt_write_stream_record(p,token,index==0?crt_file_read|0x100u:crt_file_write,index);
    }
    const auto add = [&](const char* name, unsigned arguments, auto function) {
        p.register_api(crt_dll, name, arguments, function, true);
    };
    add("fopen", 2, [](auto& q) {return crt_open_stream(q, false);});
    add("_wfopen", 2, [](auto& q) {return crt_open_stream(q, true);});
    add("__iob_func", 0, [](auto& q) {return q.state().crt_iob;});
    add("freopen", 3, [](auto& q) {return crt_open_stream(q, false, true);});
    add("_wfreopen", 3, [](auto& q) {return crt_open_stream(q, true, true);});
    add("getchar", 0, [](auto& q) {return crt_get_character(q, q.state().crt_iob);});
    add("_fgetchar", 0, [](auto& q) {return crt_get_character(q, q.state().crt_iob);});
    add("putchar", 1, [](auto& q) {return crt_put_character(q, q.state().crt_iob + crt_file_record_size);});
    add("_fputchar", 1, [](auto& q) {return crt_put_character(q, q.state().crt_iob + crt_file_record_size);});
    for (const auto name : {"getc", "_filbuf"})
        add(name, 1, [](auto& q) {return crt_get_character(q, q.argument(0));});
    for (const auto name : {"putc", "fputc", "_flsbuf"})
        add(name, 2, [](auto& q) {return crt_put_character(q, q.argument(1));});
    add("fclose", 1, crt_close_stream);
    add("fflush", 1, crt_flush_stream);
    add("fread", 4, [](auto& q) {return crt_transfer_stream(q, false);});
    add("fwrite", 4, [](auto& q) {return crt_transfer_stream(q, true);});
    add("fseek", 3, [](auto& q) {return crt_seek_stream(q, false);});
    add("_fseeki64", 4, [](auto& q) {return crt_seek_stream(q, true);});
    add("ftell", 1, [](auto& q) {return crt_tell_stream(q, false);});
    p.register_api(crt_dll, "_ftelli64", 1, [](auto& q) {return crt_tell_stream(q, true);}, true, true);
    add("feof", 1, [](auto& q) {
        auto* file = crt_stream(q, q.argument(0));
        return file && std::feof(file) ? 0x10u : 0u;
    });
    add("ferror", 1, [](auto& q) {
        auto* file = crt_stream(q, q.argument(0));
        return file && std::ferror(file) ? 0x20u : 0u;
    });
    add("clearerr", 1, [](auto& q) {
        if (auto* file = crt_stream(q, q.argument(0))) {
            std::clearerr(file);
            crt_sync_stream_record(q, q.argument(0), file);
        }
        return 0u;
    });
    add("fgetc", 1, [](auto& q) {return crt_get_character(q, q.argument(0));});
    add("fgets", 3, crt_get_stream_line);
    add("ungetc", 2, [](auto& q) {
        auto* file = crt_stream(q, q.argument(1));
        if (!file) return U32(EOF);
        const auto result = std::ungetc(std::bit_cast<std::int32_t>(q.argument(0)), file);
        crt_sync_stream_record(q, q.argument(1), file);
        return U32(result);
    });
}

std::string read_crt_bytes(Memory& memory, U32 address) {
    std::string bytes(memory.c_string_length(address), '\0');
    memory.copy_out(address, std::span(reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size()));
    return bytes;
}

U32 find_crt_substring(Process& process, bool wide) {
    auto guard = process.memory.lock();
    const auto haystack = arg(process, 0);
    const auto needle = arg(process, 1);
    if (wide) {
        constexpr std::size_t max_units = std::size_t{1} << 31;
        const auto pattern = process.read_wstring(needle, max_units);
        if (pattern.empty()) return haystack;
        const auto text = process.read_wstring(haystack, max_units);
        const auto match = text.find(pattern);
        return match == std::u16string::npos ? 0 : haystack + U32(match * 2);
    }
    const auto pattern = read_crt_bytes(process.memory, needle);
    if (pattern.empty()) return haystack;
    const auto text = read_crt_bytes(process.memory, haystack);
    const auto match = text.find(pattern);
    return match == std::string::npos ? 0 : haystack + U32(match);
}

std::string unsigned_digits(std::uint64_t value,unsigned base,bool uppercase) {
    const char* digits=uppercase?"0123456789ABCDEF":"0123456789abcdef";
    std::string result;
    do { result.push_back(digits[value%base]);value/=base; } while(value);
    std::reverse(result.begin(),result.end());
    return result;
}

#ifdef _WIN32
struct LegacyFloatRuntime {
    using CreateLocale = void* (__cdecl*)(int, const char*);
    using FreeLocale = void (__cdecl*)(void*);
    using Format = int (__cdecl*)(char*, std::size_t, const char*, void*, ...);

    using Errno = int* (__cdecl*)();
    using Atof = double (__cdecl*)(const char*,void*);
    using Strtod = double (__cdecl*)(const char*,char**,void*);
    using Wcstod = double (__cdecl*)(const wchar_t*,wchar_t**,void*);
    using Convert = char* (__cdecl*)(double,int,int*,int*);

    HMODULE module = ::LoadLibraryExW(L"msvcrt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FreeLocale free_locale = nullptr;
    Format format = nullptr;
    Errno errno_address = nullptr;
    Atof atof = nullptr;
    Strtod strtod = nullptr;
    Wcstod wcstod = nullptr;
    Convert ecvt = nullptr, fcvt = nullptr;
    void* locale = nullptr;

    LegacyFloatRuntime() {
        if (!module) return;
        const auto create_locale = reinterpret_cast<CreateLocale>(::GetProcAddress(module, "_create_locale"));
        free_locale = reinterpret_cast<FreeLocale>(::GetProcAddress(module, "_free_locale"));
        format = reinterpret_cast<Format>(::GetProcAddress(module, "_snprintf_l"));
        errno_address = reinterpret_cast<Errno>(::GetProcAddress(module, "_errno"));
        atof = reinterpret_cast<Atof>(::GetProcAddress(module, "_atof_l"));
        strtod = reinterpret_cast<Strtod>(::GetProcAddress(module, "_strtod_l"));
        wcstod = reinterpret_cast<Wcstod>(::GetProcAddress(module, "_wcstod_l"));
        ecvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_ecvt"));
        fcvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_fcvt"));
        if (create_locale && free_locale) locale = create_locale(LC_ALL, "C");
    }
    ~LegacyFloatRuntime() {
        if (locale) free_locale(locale);
        if (module) ::FreeLibrary(module);
    }
};

const LegacyFloatRuntime& legacy_float_runtime() {
    static const LegacyFloatRuntime legacy;
    return legacy;
}

U32 crt_decimal_conversion(Process& process, bool fixed) {
    const auto dec_address = process.argument(3), sign_address = process.argument(4);
    if (!dec_address || !sign_address) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto& memory = process.memory;
    memory.check(dec_address, 4, Memory::Write);
    memory.check(sign_address, 4, Memory::Write);
    const auto& legacy = legacy_float_runtime();
    const auto convert = fixed ? legacy.fcvt : legacy.ecvt;
    if (!convert || !legacy.errno_address)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "Windows legacy decimal conversion unavailable");

    const auto bits = (std::uint64_t(process.argument(1)) << 32) | process.argument(0);
    const auto count = std::bit_cast<std::int32_t>(process.argument(2));
    const bool aliased = dec_address == sign_address;
    int decimal = 0, sign = 0;
    auto& host_errno = *legacy.errno_address();
    const auto saved_errno = std::exchange(host_errno, 0);
    const auto result = convert(std::bit_cast<double>(bits), count, &decimal, aliased ? &decimal : &sign);
    const auto error = std::exchange(host_errno, saved_errno);
    if (!result) {
        if (error) crt_stream_error(process, error);
        return 0;
    }

    const auto length = std::char_traits<char>::length(result);
    if (length >= Process::guest_conversion_capacity)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "legacy decimal result exceeds guest buffer");
    const auto buffer = process.guest_conversion_address();
    memory.copy_in(buffer, std::span(reinterpret_cast<const std::uint8_t*>(result), length + 1));
    if (!aliased) memory.store(sign_address, U32(sign), 32);
    memory.store(dec_address, U32(decimal), 32);
    return buffer;
}

enum class CrtFloatingText { atof, strtod, wcstod };

U32 crt_floating_text(Process& process,CrtFloatingText kind) {
    constexpr std::size_t max_input=32768;
    const U32 input=arg(process,0);
    const U32 end_output=kind==CrtFloatingText::atof?0:arg(process,1);
    if(end_output)process.memory.check(end_output,4,Memory::Write);
    alignas(16) double value=0;
    U32 guest_end=input;
    int error=0;

    if(!input) {
        if(end_output)process.memory.store(end_output,0,32);
        (void)crt_invalid_parameter(process,EINVAL);
        if(process.exited())return 0;
    } else {
        const auto& legacy=legacy_float_runtime();
        if(!legacy.locale || !legacy.errno_address)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        const auto convert=[&](auto operation) {
            int& host_errno=*legacy.errno_address();
            const int previous=host_errno;
            host_errno=0;
            const auto result=operation();
            error=host_errno;
            host_errno=previous;
            return result;
        };
        if(kind==CrtFloatingText::wcstod && legacy.wcstod) {
            const auto input16=process.read_wstring(input,max_input);
            const std::wstring text(input16.begin(),input16.end());
            wchar_t* end=nullptr;
            value=convert([&] { return legacy.wcstod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str())*2;
        } else if(kind==CrtFloatingText::strtod && legacy.strtod) {
            const auto text=process.read_string(input,max_input);
            char* end=nullptr;
            value=convert([&] { return legacy.strtod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str());
        } else if(kind==CrtFloatingText::atof && legacy.atof) {
            const auto text=process.read_string(input,max_input);
            value=convert([&] { return legacy.atof(text.c_str(),legacy.locale); });
        } else {
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        }
    }

    auto cpu=process.cpu;
    x87_execute(cpu,wr_x87_221_m0,&value,0x500); // FLD m64real
    if(input && end_output)process.memory.store(end_output,guest_end,32);
    crt_stream_error(process,error);
    process.cpu.fp=cpu.fp;
    return 0;
}

#endif


// Marshals x86 cdecl varargs from guest DWORD stack slots. Supports text, PE32
// pointers, integers and legacy decimal floating point.
// The formatter buffers at most one million output code units.
template<bool Wide=false>
auto crt_printf_output(Process& process, unsigned format_arg, bool explicit_list) {
    using Char=std::conditional_t<Wide,char16_t,char>;
    using String=std::basic_string<Char>;
    using View=std::basic_string_view<Char>;
    constexpr std::size_t max_format=32768,max_output=1024*1024;
    const auto pointer=arg(process,format_arg);
    const auto format=[&] {
        if constexpr(Wide)return process.read_wstring(pointer,max_format);
        else return process.read_string(pointer,max_format);
    }();
    String output;
    const unsigned first_arg=format_arg+1;
    auto address=explicit_list ? std::uint64_t(arg(process,first_arg))
        : std::uint64_t(process.cpu.r[ESP])+4u*(first_arg+1);
    unsigned words=0;
    const auto take=[&] {
        if(words++>=62)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT formatter exceeds 62 guest vararg words");
        if(address+4>UINT64_C(0x100000000))
            throw GuestFault(FaultKind::memory,U32(address),"CRT argument list wraps");
        const auto value=process.memory.load(U32(address),32);
        address+=4;
        return value;
    };
    const auto take_wide=[&]() {
        const auto low=take();
        return std::uint64_t(low)|(std::uint64_t(take())<<32);
    };
    const auto append=[&](View value){if(value.size()>max_output-output.size())throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT print output exceeds code unit limit");output.append(value);};
    const auto unsupported=[&](std::string_view detail)->void{throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported CRT print format: "+std::string(detail));};
    for(std::size_t cursor=0;cursor<format.size();) {
        if(format[cursor]!='%'){append(View(format).substr(cursor++,1));continue;}
        ++cursor;
        if(cursor<format.size() && format[cursor]=='%'){append(View(format).substr(cursor++,1));continue;}
        bool left=false,plus=false,space=false,alternate=false,zero=false;
        for(bool flags=true;flags && cursor<format.size();)switch(format[cursor]) {
            case '-':left=true;++cursor;break;case '+':plus=true;++cursor;break;case ' ':space=true;++cursor;break;
            case '#':alternate=true;++cursor;break;case '0':zero=true;++cursor;break;default:flags=false;break;
        }
        int width=0;
        if(cursor<format.size() && format[cursor]=='*') {
            const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
            if(raw<0){left=true;if(raw==std::numeric_limits<std::int32_t>::min())unsupported("width is INT_MIN");width=-raw;}else width=raw;
        } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
            if(width>int(max_output/10))unsupported("width exceeds safety bound");width=width*10+(format[cursor++]-'0');
        }
        bool precision_set=false;int precision=0;
        if(cursor<format.size() && format[cursor]=='.') {
            precision_set=true;++cursor;
            if(cursor<format.size() && format[cursor]=='*') {
                const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
                if(raw<0)precision_set=false;else precision=raw;
            } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
                if(precision>int(max_output/10))unsupported("precision exceeds safety bound");precision=precision*10+(format[cursor++]-'0');
            }
        }
        if(width>int(max_output) || (precision_set && precision>int(max_output)))unsupported("width or precision exceeds safety bound");
        enum class Length { plain,byte,word,dword,qword,long_double,wide_char } length=Length::plain;
        if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::word;if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::byte;}}
        else if(cursor<format.size() && format[cursor]=='l') {
            ++cursor;
            length=Length::dword;
            if(cursor<format.size() && format[cursor]=='l') { ++cursor;length=Length::qword; }
        } else if(cursor<format.size() && format[cursor]=='I') {
            length=Length::dword;
            if(cursor+2<format.size() && format[cursor+1]=='6' && format[cursor+2]=='4') {
                cursor+=3;length=Length::qword;
            } else if(cursor+2<format.size() && format[cursor+1]=='3' && format[cursor+2]=='2') cursor+=3;
            else ++cursor;
        } else if(cursor<format.size() && format[cursor]=='L') {
            ++cursor;
            length=Length::long_double;
        } else if(cursor<format.size() && format[cursor]=='w') {
            ++cursor;
            length=Length::wide_char;
        } else if(cursor<format.size() && (format[cursor]=='z' || format[cursor]=='t' || format[cursor]=='j')) {
            unsupported("length modifier");
        }
        if(cursor>=format.size())unsupported("incomplete conversion");
        if(U32(format[cursor])>127)unsupported("non-ASCII conversion");
        const char conversion=char(format[cursor++]);
        String value,prefix;
        if(conversion=='s' || conversion=='S' || conversion=='c' || conversion=='C') {
            const bool character=conversion=='c' || conversion=='C';
            const bool uppercase=conversion=='S' || conversion=='C';
            const bool wide_input=length==Length::dword || length==Length::wide_char ||
                (length==Length::plain && Wide!=uppercase);
            if(length!=Length::plain && length!=Length::word &&
                length!=Length::dword && length!=Length::wide_char)unsupported("length modifier on text");
            if(!Wide && wide_input)unsupported("wide text in narrow output");
            if(plus || space || alternate || zero || (character && precision_set))unsupported("flags or precision on text");
            const auto argument=take();
            if(character) {
                value.push_back(Char(argument&(wide_input?0xffffu:0xffu)));
            } else if(!argument) {
                constexpr std::string_view null_string="(null)";
                const auto count=precision_set?std::min(std::size_t(precision),null_string.size()):null_string.size();
                value.assign(null_string.begin(),null_string.begin()+count);
            } else if(!precision_set) {
                if constexpr(Wide) {
                    if(wide_input)value=process.read_wstring(argument,max_format);
                    else {
                        const auto bytes=process.read_string(argument,max_format);
                        for(unsigned char byte:bytes)value.push_back(Char(byte));
                    }
                } else value=process.read_string(argument,max_format);
            } else {
                const unsigned unit_size=wide_input?2u:1u;
                const auto limit=std::size_t(precision);
                for(std::size_t i=0;i<limit;++i) {
                    const auto position=std::uint64_t(argument)+i*unit_size;
                    if(position+unit_size>UINT64_C(0x100000000))
                        throw GuestFault(FaultKind::memory,argument,"CRT format string argument wraps");
                    const auto unit=process.memory.load(U32(position),unit_size*8);
                    if(!unit)break;
                    value.push_back(Char(unit));
                }
            }
        } else if(conversion=='p') {
            if(length!=Length::plain || plus || space)unsupported("modifier on %p");
            const auto argument=take();
            const auto digits=unsigned_digits(argument,16,true);
            value.assign(digits.begin(),digits.end());
            value.insert(0,8-value.size(),'0');
            if(alternate && argument)prefix={Char('0'),Char('X')};
            // Legacy CRT fixes pointer precision at eight digits on x86.
            zero=false;
        } else if(std::string_view("feEgG").find(conversion)!=std::string_view::npos) {
#ifdef _WIN32
            if(length!=Length::plain && length!=Length::dword && length!=Length::long_double)
                unsupported("length modifier on decimal floating point");
            const auto& legacy=legacy_float_runtime();
            if(!legacy.locale || !legacy.format)unsupported("Windows legacy floating-point formatter unavailable");

            // Build one trusted conversion and pass a typed host double. Guest
            // stack storage and the original format never reach host varargs.
            std::string spec="%";
            if(left)spec+='-';
            if(plus)spec+='+';
            if(space)spec+=' ';
            if(alternate)spec+='#';
            if(zero)spec+='0';
            if(width)spec+=std::to_string(width);
            if(precision_set)spec+='.'+std::to_string(precision);
            spec+=conversion;
            const auto limit=std::min(max_output-output.size(),
                std::max(std::size_t(width),std::size_t(precision_set?precision:6)+320));
            std::string formatted(limit+1,'\0');
            const auto n=legacy.format(formatted.data(),formatted.size(),spec.c_str(),
                legacy.locale,std::bit_cast<double>(take_wide()));
            if(n<0 || std::size_t(n)>limit)unsupported("decimal floating-point output exceeds bound");
            if constexpr(Wide)append(String(formatted.begin(),formatted.begin()+n));
            else append(std::string_view(formatted.data(),std::size_t(n)));
            continue;
#else
            unsupported("decimal floating-point formatting requires the Windows legacy CRT");
#endif
        } else if(conversion=='d' || conversion=='i' || conversion=='u' || conversion=='o' || conversion=='x' || conversion=='X') {
            if(length==Length::long_double || length==Length::wide_char)unsupported("length modifier on integer");
            const bool wide_integer=length==Length::qword;
            std::uint64_t magnitude=wide_integer?take_wide():take();
            auto raw=std::uint32_t(magnitude);
            const bool signed_conversion=conversion=='d'||conversion=='i';
            if(length==Length::byte){raw&=0xffu;if(signed_conversion && (raw&0x80u))raw|=0xffffff00u;}
            else if(length==Length::word){raw&=0xffffu;if(signed_conversion && (raw&0x8000u))raw|=0xffff0000u;}
            if(!wide_integer)magnitude=raw;
            if(signed_conversion) {
                const auto number=wide_integer?std::bit_cast<std::int64_t>(magnitude):std::bit_cast<std::int32_t>(raw);
                if(number<0){prefix.push_back('-');magnitude=std::uint64_t{0}-std::uint64_t(number);}else if(plus)prefix.push_back('+');else if(space)prefix.push_back(' ');
            } else if(plus || space)unsupported("sign flag on unsigned conversion");
            const unsigned base=conversion=='o'?8:(conversion=='x'||conversion=='X'?16:10);
            if(!precision_set || precision!=0 || magnitude!=0) {
                const auto digits=unsigned_digits(magnitude,base,conversion=='X');
                value.assign(digits.begin(),digits.end());
            }
            if(precision_set && value.size()<std::size_t(precision))value.insert(0,std::size_t(precision)-value.size(),'0');
            if(alternate && base==8 && (value.empty() || value.front()!='0'))prefix+='0';
            if(alternate && base==16 && magnitude) {
                prefix.push_back('0');
                prefix.push_back(conversion);
            }
        } else unsupported(std::string("%")+conversion);
        const auto padding=width>int(prefix.size()+value.size())?std::size_t(width)-prefix.size()-value.size():0;
        if(!left && zero && !precision_set){append(prefix);append(String(padding,'0'));append(value);}
        else {if(!left)append(String(padding,' '));append(prefix);append(value);if(left)append(String(padding,' '));}
    }
    return output;
}

enum class CrtPrintBuffer { unbounded, legacy_limit, secure, secure_limit };

template<class Char>
void crt_store_print_output(Process& process, U32 destination, std::basic_string_view<Char> output, bool terminated) {
    const auto bytes=output.size()*sizeof(Char);
    process.memory.check(destination,bytes+std::size_t(terminated)*sizeof(Char),Memory::Write);
    process.memory.copy_in(destination,
        std::span(reinterpret_cast<const std::uint8_t*>(output.data()),bytes));
    if(terminated)process.memory.store(destination+U32(bytes),0,8*sizeof(Char));
}

template<bool Wide=false>
U32 crt_print_buffer(Process& process,CrtPrintBuffer mode,bool explicit_list) {
    const bool legacy=mode==CrtPrintBuffer::legacy_limit;
    const bool secure=mode==CrtPrintBuffer::secure || mode==CrtPrintBuffer::secure_limit;
    const bool counted=mode==CrtPrintBuffer::secure_limit;
    const unsigned format_arg=counted?3:mode==CrtPrintBuffer::unbounded?1:2;
    const U32 destination=arg(process,0);
    const U32 capacity=legacy || secure ? arg(process,1) : UINT32_MAX;
    const U32 count=counted ? arg(process,2) : UINT32_MAX;
    if(counted && !destination && !capacity && !count)return 0;
    const bool measure=legacy && !destination && !capacity;
    if(!arg(process,format_arg) || (!destination && !measure) || (secure && !capacity)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    using Char=std::conditional_t<Wide,char16_t,char>;
    const auto storage=crt_printf_output<Wide>(process,format_arg,explicit_list);
    const std::basic_string_view<Char> output(storage);
    if(measure)return U32(output.size());
    if(legacy && output.size()>=capacity) {
        if(capacity)crt_store_print_output(process,destination,output.substr(0,capacity),false);
        crt_stream_error(process,ERANGE);
        return output.size()==capacity?capacity:U32(-1);
    }
    if(secure) {
        const U32 limit=std::min(count,capacity-1);
        if(output.size()>limit) {
            crt_store_print_output(process,destination,output.substr(0,limit),true);
            const bool permitted=counted && (count<capacity || count==UINT32_MAX);
            if(!permitted) {
                process.memory.store(destination,0,8*sizeof(Char));
                (void)crt_invalid_parameter(process,ERANGE);
            }
            return U32(-1);
        }
    }
    crt_store_print_output(process,destination,output,true);
    return U32(output.size());
}

U32 crt_print_stream(Process& process,bool standard,bool explicit_list) {
    const U32 token=standard?process.state().crt_iob+crt_file_record_size:arg(process,0);
    auto* file=crt_stream(process,token);
    if(!file)return U32(-1);
    const unsigned format_arg=standard?0:1;
    if(!arg(process,format_arg)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    const auto output=crt_printf_output(process,format_arg,explicit_list);
    errno=0;
    const auto written=std::fwrite(output.data(),1,output.size(),file);
    if(written!=output.size())crt_stream_error(process,errno);
    crt_sync_stream_record(process,token,file);
    return written==output.size()?U32(written):U32(-1);
}

// MSVCR80's narrow C-locale classifiers return their legacy _ctype mask bit,
// not a normalized boolean. The x86 release CRT indexes nonnegative inputs by
// their low byte; negative values are unclassified. Case conversion only
// changes an actual ASCII letter and otherwise preserves the complete int.
U32 crt_ctype_flags(unsigned char c) {
    U32 bits=0;
    if(c>='A' && c<='Z')bits|=0x01;
    if(c>='a' && c<='z')bits|=0x02;
    if(c>='0' && c<='9')bits|=0x04;
    if((c>=9 && c<=13) || c==' ')bits|=0x08;
    if(c>=0x21 && c<=0x7e && !(bits&0x07))bits|=0x10;
    if(c<0x20 || c==0x7f)bits|=0x20;
    if(c==' ')bits|=0x40;
    if((c>='0' && c<='9') || (c>='A' && c<='F') || (c>='a' && c<='f'))bits|=0x80;
    return bits;
}

U32 crt_narrow_ctype(U32 input,U32 requested) {
    if(input&0x80000000u)return 0;
    return crt_ctype_flags(std::uint8_t(input)) & requested;
}

void install_crt_ctype(Process& process, const char* crt_dll) {
    constexpr std::array<std::uint8_t,4> zero{};
    constexpr std::array<std::uint8_t,4> c_locale_max{1,0,0,0};

    // _pctype is an imported PE32 pointer variable. The first table word
    // precedes byte zero and supplies the unclassified EOF entry at [-1].
    constexpr U32 table_bytes=257*2;
    const auto table=process.allocate_bytes(table_bytes);
    for(U32 value=0;value<256;++value)
        process.memory.store(table+(value+1)*2,crt_ctype_flags(std::uint8_t(value)),16);
    process.memory.protect(table,table_bytes,Memory::Read);
    const auto slot=process.register_data(crt_dll,"_pctype",zero);
    process.memory.store(slot,table+2,32);
    process.register_data(crt_dll,"__mb_cur_max",c_locale_max);

    process.register_api(crt_dll,"_isctype",2,[](auto& q) {
        const auto value=arg(q,0);
        return value<=255 ? crt_ctype_flags(std::uint8_t(value)) & arg(q,1) : 0u;
    },true);
    // The modeled single-byte CRT locale has no multibyte lead bytes.
    process.register_api(crt_dll,"_ismbblead",1,[](auto&) {return 0u;},true);
}

U32 crt_begin_thread(Process& process, bool extended) {
    const U32 entry = process.argument(extended ? 2 : 0);
    const U32 failure = extended ? 0u : UINT32_MAX;
    if (!entry) {
        process.set_error(0);
        (void)crt_invalid_parameter(process, EINVAL);
        return failure;
    }

    const U32 flags = extended ? process.argument(4) : 0;
    const U32 security = extended ? process.argument(0) : 0;
    bool inherit = false;
    if (security) {
        process.memory.check(security, 12, Memory::Read);
        if (process.memory.load(security + 4, 32))
            throw GuestFault(FaultKind::unsupported, process.cpu.eip,
                             "guest CRT thread security descriptors not implemented");
        inherit = process.memory.load(security + 8, 32) != 0;
    }
    if (flags & ~0x00010004u)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip,
                         "guest CRT thread creation flags not implemented");

    const U32 handle = process.create_guest_thread(
        entry, process.argument(extended ? 3 : 2), process.argument(1),
        (flags & 4u) != 0, extended ? process.argument(5) : 0, !extended);
    if (!handle) {
        process.memory.store(process.guest_errno_address(), process.last_error == 8 ? ENOMEM : EAGAIN, 32);
        return failure;
    }
    if (inherit) process.state().handle_flags.emplace(handle, inherit_flag);
    return handle;
}

} // namespace

namespace detail {

void crt_sync_stream_record(Process& process, U32 token, std::FILE* file) {
    constexpr U32 eof = 0x10, error = 0x20;
    auto flags = process.memory.load(token + 12, 32) & ~(eof | error);
    if (std::feof(file)) flags |= eof;
    if (std::ferror(file)) flags |= error;
    process.memory.store(token + 12, flags, 32);
    process.memory.store(token + 4, 0, 32); // _cnt: inline macros use the slow path.
}

std::FILE* crt_stream(Process& process, U32 token) {
    const auto& streams = process.state().crt_streams;
    if (const auto found = streams.find(token); found != streams.end() && found->second.stream)
        return found->second.stream.get();
    if (!token) (void)crt_invalid_parameter(process, EINVAL);
    else crt_stream_error(process, EBADF);
    return nullptr;
}

U32 crt_get_stream_byte(Process& process, std::FILE* file) {
    errno = 0;
    const int byte = std::fgetc(file);
    if (byte == EOF && std::ferror(file)) crt_stream_error(process, errno);
    return U32(byte);
}

#ifdef _WIN32
std::uint64_t vc80_scan_decimal(Process& process,const std::string& token,bool wide) {
    // Work only with private host ASCII and a typed scalar scratch.
    using Float = int (__cdecl*)(float*,const char*,void*);
    using Double = int (__cdecl*)(double*,const char*,void*);
    const auto& legacy = legacy_float_runtime();
    static const auto float_read = legacy.module ?
        reinterpret_cast<Float>(::GetProcAddress(legacy.module,"_atoflt_l")) : nullptr;
    static const auto double_read = legacy.module ?
        reinterpret_cast<Double>(::GetProcAddress(legacy.module,"_atodbl_l")) : nullptr;
    if (!legacy.locale || !legacy.errno_address || !float_read || !double_read)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows legacy scanf decimal conversion unavailable");

    int& host_errno = *legacy.errno_address();
    const auto saved_errno = host_errno;
    if (wide) {
        double value = 0;
        (void)double_read(&value, token.c_str(), legacy.locale);
        host_errno = saved_errno;
        return std::bit_cast<std::uint64_t>(value);
    }
    float value = 0;
    (void)float_read(&value, token.c_str(), legacy.locale);
    host_errno = saved_errno;
    return std::bit_cast<U32>(value);
}
#endif

} // namespace detail

#include "msvcp80_istream.hpp"
#include "guest_spawn.hpp"
#include "guest_popen.hpp"
#include "vc80_onexit_locks.hpp"
#include "vc80_signal.hpp"

namespace {

void install_crt_module(Process& p, const char* crt_dll) {
    vc80_signal::install(p);
    vc80_onexit_locks::install(p);
    vc80_exception::install(p);
    vc80_string::install(p);
    vc80_istream::install(p);
    const std::array<std::uint8_t,4> zero_data{};
    p.register_data(crt_dll,"_adjust_fdiv",zero_data);
    constexpr std::array<std::uint8_t,8> positive_infinity{0,0,0,0,0,0,0xf0,0x7f};
    p.register_data(crt_dll,"_HUGE",positive_infinity);
    constexpr std::array<std::uint8_t,4> float_infinity{0,0,0x80,0x7f};
    constexpr std::array<std::uint8_t,4> float_signaling_nan{1,0,0x80,0x7f};
    p.register_data("msvcp80.dll","_FInf",float_infinity);
    p.register_data("msvcp80.dll","_FSnan",float_signaling_nan);
    p.register_api("msvcp80.dll","wctype",1,[](auto& q)->U32{
        constexpr std::pair<std::string_view,U32> classes[] = {
            {"alnum",0x107},{"alpha",0x103},{"cntrl",0x20},{"digit",0x04},
            {"graph",0x117},{"lower",0x02},{"print",0x157},{"punct",0x10},
            {"space",0x08},{"upper",0x01},{"xdigit",0x80},
        };
        const auto property=q.read_string(q.argument(0));
        for(const auto& [name,mask]:classes)if(property==name)return mask;
        return 0;
    },true);
    auto& state=p.state();
    state.crt_command_line_data=p.register_data(crt_dll,"_acmdln",zero_data);
    p.memory.store(state.crt_command_line_data,state.command_line,32);
    p.register_api(crt_dll,"_getpid",0,[](auto&){return guest_process_id;},true);
    p.state().crt_argc_data=p.register_data(crt_dll,"__argc",zero_data);
    p.state().crt_argv_data=p.register_data(crt_dll,"__argv",zero_data);
    install_crt_ctype(p, crt_dll);
    install_crt_multibyte(p);
    const auto copy_bytes=[](Process& q){
        const auto destination=arg(q,0);
        q.memory.move_bytes(destination,arg(q,1),arg(q,2));
        return destination;
    };
    p.register_api(crt_dll,"memcpy",3,copy_bytes,true);
    p.register_api(crt_dll,"memmove",3,copy_bytes,true);
    p.register_api(crt_dll,"memset",3,[](auto& q){
        const auto destination=arg(q,0);
        q.memory.fill(destination,arg(q,2),std::uint8_t(arg(q,1)));
        return destination;
    },true);
    p.register_api(crt_dll,"memcmp",3,[](auto& q){return U32(q.memory.compare_bytes(arg(q,0),arg(q,1),arg(q,2)));},true);
    p.register_api(crt_dll,"strlen",1,[](auto& q){return q.memory.c_string_length(arg(q,0));},true);
    const auto ctype=[&](const char* name,U32 mask){p.register_api(crt_dll,name,1,[mask](auto& q){return crt_narrow_ctype(arg(q,0),mask);},true);};
    ctype("isalnum",0x07);ctype("isdigit",0x04);ctype("isprint",0x57);ctype("isspace",0x08);ctype("isxdigit",0x80);
    p.register_api(crt_dll,"tolower",1,[](auto& q){return crt_ascii_lower(arg(q,0));},true);
    p.register_api(crt_dll,"toupper",1,[](auto& q){return crt_ascii_upper(arg(q,0));},true);
    p.register_api(crt_dll, "_stricmp", 2, [](auto& q) { return compare_crt_case(q, 8, false); }, true);
    p.register_api(crt_dll, "_strnicmp", 3, [](auto& q) { return compare_crt_case(q, 8, true); }, true);
    p.register_api(crt_dll, "_wcsicmp", 2, [](auto& q) { return compare_crt_case(q, 16, false); }, true);
    p.register_api(crt_dll, "_wcsnicmp", 3, [](auto& q) { return compare_crt_case(q, 16, true); }, true);
    p.register_api(crt_dll, "_strlwr", 1, [](auto& q) { return change_crt_case(q, 8, false); }, true);
    p.register_api(crt_dll, "_strupr", 1, [](auto& q) { return change_crt_case(q, 8, true); }, true);
    p.register_api(crt_dll, "_wcslwr", 1, [](auto& q) { return change_crt_case(q, 16, false); }, true);
    p.register_api(crt_dll, "_wcsupr", 1, [](auto& q) { return change_crt_case(q, 16, true); }, true);
    p.register_api(crt_dll, "strcmp", 2, [](auto& q) {
        return U32(q.memory.compare_c_strings(arg(q, 0), arg(q, 1)));
    }, true);
    p.register_api(crt_dll, "strncmp", 3, [](auto& q) {
        return U32(q.memory.compare_c_strings(arg(q, 0), arg(q, 1), arg(q, 2)));
    }, true);
    p.register_api(crt_dll, "strchr", 2, [](auto& q) {
        return q.memory.find_c_string_byte(arg(q, 0), std::uint8_t(arg(q, 1)), false);
    }, true);
    p.register_api(crt_dll, "strrchr", 2, [](auto& q) {
        return q.memory.find_c_string_byte(arg(q, 0), std::uint8_t(arg(q, 1)), true);
    }, true);
    p.register_api(crt_dll, "strcpy", 2, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), false);
        return destination;
    }, true);
    p.register_api(crt_dll, "strcat", 2, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), true);
        return destination;
    }, true);
    p.register_api(crt_dll, "strncat", 3, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), true, arg(q, 2));
        return destination;
    }, true);
    p.register_api(crt_dll, "strncpy", 3, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string_padded(destination, arg(q, 1), arg(q, 2));
        return destination;
    }, true);
    p.register_api(crt_dll,"sprintf",2,[](auto& q){
        return crt_print_buffer(q,CrtPrintBuffer::unbounded,false);
    },true);
    p.register_api(crt_dll, "strstr", 2, [](auto& q) {
        return find_crt_substring(q, false);
    }, true);
    p.register_api(crt_dll, "wcsstr", 2, [](auto& q) {
        return find_crt_substring(q, true);
    }, true);
    p.register_api(crt_dll, "strpbrk", 2, [](auto& q) -> U32 {
        auto guard = q.memory.lock();
        const auto address = arg(q, 0);
        const auto choices = read_crt_bytes(q.memory, arg(q, 1));
        if (choices.empty()) return 0;
        std::array<bool, 256> accepted{};
        for (char byte : choices) accepted[std::uint8_t(byte)] = true;
        const auto text = read_crt_bytes(q.memory, address);
        const auto match = std::find_if(text.begin(), text.end(),
            [&](char byte) { return accepted[std::uint8_t(byte)]; });
        return match == text.end() ? 0 : address + U32(match - text.begin());
    }, true);
    p.register_api(crt_dll, "_set_invalid_parameter_handler", 1, [](auto& q) {
        return std::exchange(q.state().crt_invalid_parameter_handler, q.argument(0));
    }, true);
    p.register_api(crt_dll, "_invoke_watson", 5, [](auto& q) {
        q.exit(crt_invalid_parameter_status, false);
        return 0u;
    }, true);
    p.register_api(crt_dll, "memcpy_s", 4, [](auto& q) {return crt_secure_memory_copy(q, false);}, true);
    p.register_api(crt_dll, "memmove_s", 4, [](auto& q) {return crt_secure_memory_copy(q, true);}, true);
    p.register_api(crt_dll, "strcpy_s", 3, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::copy);
    }, true);
    p.register_api(crt_dll, "strcat_s", 3, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::append);
    }, true);
    p.register_api(crt_dll, "strncpy_s", 4, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::limited);
    }, true);
    p.register_api(crt_dll, "_beginthread", 3, [](auto& q) {return crt_begin_thread(q, false);}, true);
    p.register_api(crt_dll, "_beginthreadex", 6, [](auto& q) {return crt_begin_thread(q, true);}, true);
    p.register_api(crt_dll, "_endthread", 0, [](auto& q) {q.exit_guest_thread(0, true);return 0u;}, true);
    p.register_api(crt_dll, "_endthreadex", 1, [](auto& q) {q.exit_guest_thread(q.argument(0));return 0u;}, true);
    p.register_api(crt_dll, "_errno", 0, [](auto& q) {return q.guest_errno_address();}, true);
    p.register_api(crt_dll,"_spawnv",3,crt_spawnv,true);
    p.register_api(crt_dll,"_popen",2,crt_popen,true);
    p.register_api(crt_dll,"_pclose",1,crt_pclose,true);
#ifdef _WIN32
    p.register_api(crt_dll,"atof",1,[](auto& q){return crt_floating_text(q,CrtFloatingText::atof);},true);
    p.register_api(crt_dll,"strtod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::strtod);},true);
    p.register_api(crt_dll,"wcstod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::wcstod);},true);
#endif
#ifdef _WIN32
    install_crt_path_apis(p);
    crt_find::install(p);
#endif
    const auto crt_decimal32 = [](auto& q) {return parse_crt_integer<std::int32_t>(q, 10, 0);};
    p.register_api(crt_dll, "atoi", 1, crt_decimal32, true);
    p.register_api(crt_dll, "atol", 1, crt_decimal32, true);
    p.register_api(crt_dll, "_atoi64", 1, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::int64_t>(q, 10, 0));
    }, true, true);
    p.register_api(crt_dll, "strtol", 3, [](auto& q) {
        return parse_crt_integer<std::int32_t>(q, q.argument(2), q.argument(1));
    }, true);
    p.register_api(crt_dll, "strtoul", 3, [](auto& q) {
        return parse_crt_integer<std::uint32_t>(q, q.argument(2), q.argument(1));
    }, true);
    p.register_api(crt_dll, "_strtoi64", 3, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::int64_t>(q, q.argument(2), q.argument(1)));
    }, true, true);
    p.register_api(crt_dll, "_strtoui64", 3, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::uint64_t>(q, q.argument(2), q.argument(1)));
    }, true, true);
    p.register_api(crt_dll, "abs", 1, [](auto& q) {
        const auto value = arg(q, 0);
        return value & 0x80000000u ? U32{0} - value : value;
    }, true);
    p.register_api(crt_dll, "_finite", 2, [](auto& q) {
        return U32((arg(q, 1) & 0x7ff00000u) != 0x7ff00000u);
    }, true);
    p.register_api(crt_dll, "_isnan", 2, [](auto& q) {
        const auto high = arg(q, 1);
        const auto low = arg(q, 0);
        return U32((high & 0x7ff00000u) == 0x7ff00000u && ((high & 0x000fffffu) || low));
    }, true);
    const auto initterm=[](Process& q,bool stop_on_error){const auto begin=q.argument(0),end=q.argument(1);if(end<begin || ((begin|end)&3u) || std::uint64_t(end)-begin>4ull*65536)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"invalid CRT initializer range");q.memory.check(begin,end-begin,Memory::Read);for(auto at=begin;at<end;at+=4){const auto target=q.memory.load(at,32);if(!target)continue;const auto result=q.callback(target,{},false);if(stop_on_error && result)return result;}return 0u;};
    const auto run_onexit=[](Process& q){if(q.state().crt_terminating)return;q.state().crt_terminating=true;try{while(!q.state().crt_onexit.empty()){const auto target=q.state().crt_onexit.back();q.state().crt_onexit.pop_back();(void)q.callback(target,{},false);}q.state().crt_terminating=false;}catch(...){q.state().crt_terminating=false;throw;}};
    p.register_api(crt_dll,"_initterm_e",2,[initterm](auto& q){return initterm(q,true);},true);
    p.register_api(crt_dll,"_initterm",2,[initterm](auto& q){(void)initterm(q,false);return 0u;},true);
    p.register_api(crt_dll, "_aligned_malloc", 2, [](auto& q) {
        return crt_aligned_reallocate(q, 0, q.argument(0), q.argument(1), 0);
    }, true);
    p.register_api(crt_dll, "_aligned_offset_malloc", 3, [](auto& q) {
        return crt_aligned_reallocate(q, 0, q.argument(0), q.argument(1), q.argument(2));
    }, true);
    p.register_api(crt_dll, "_aligned_realloc", 3, [](auto& q) {
        return crt_aligned_reallocate(q, q.argument(0), q.argument(1), q.argument(2), 0);
    }, true);
    p.register_api(crt_dll, "_aligned_offset_realloc", 4, [](auto& q) {
        return crt_aligned_reallocate(q, q.argument(0), q.argument(1), q.argument(2), q.argument(3));
    }, true);
    p.register_api(crt_dll, "_aligned_recalloc", 4, [](auto& q) {
        return crt_aligned_recalloc(q, 0);
    }, true);
    p.register_api(crt_dll, "_aligned_offset_recalloc", 5, [](auto& q) {
        return crt_aligned_recalloc(q, q.argument(4));
    }, true);
    p.register_api(crt_dll, "_aligned_msize", 3, [](auto& q) {
        return crt_aligned_size(q, q.argument(0));
    }, true);
    p.register_api(crt_dll, "_aligned_free", 1, [](auto& q) {
        crt_aligned_free(q, q.argument(0));
        return 0u;
    }, true);
    p.register_api(crt_dll,"malloc",1,[](auto& q){return crt_allocate(q,arg(q,0));},true);
    p.register_api(crt_dll,"calloc",2,[](auto& q){const auto count=std::uint64_t(arg(q,0)),size=std::uint64_t(arg(q,1)),total=count*size;return total>0xffffffffu?0u:crt_allocate(q,U32(total));},true);
    p.register_api(crt_dll,"realloc",2,[](auto& q){return crt_reallocate(q,arg(q,0),arg(q,1));},true);
    p.register_api(crt_dll,"free",1,[](auto& q){const auto pointer=arg(q,0);if(pointer)(void)heap_free(q,crt_heap(q),0,pointer);return 0u;},true);
    p.register_api(crt_dll,"_recalloc",3,[](auto& q){const auto pointer=arg(q,0);const auto count=std::uint64_t(arg(q,1)),size=std::uint64_t(arg(q,2)),total=count*size;return total>0xffffffffu?0u:crt_reallocate(q,pointer,U32(total),true);},true);
    p.register_api(crt_dll,"_strdup",1,[](auto& q) {
        const auto source=arg(q,0);
        if(!source)return 0u;
        auto guard=q.memory.lock();
        const auto length=q.memory.c_string_length(source);
        if(length==0xffffffffu)return 0u;
        const auto duplicate=crt_allocate(q,length+1);
        if(duplicate)q.memory.move_bytes(duplicate,source,std::size_t(length)+1);
        return duplicate;
    },true);
    p.register_api(crt_dll,"__set_app_type",1,[](auto& q){q.state().crt_app_type=q.argument(0);return 0u;},true);
    p.register_api(crt_dll,"_encode_pointer",1,[](auto& q){return q.argument(0)^0xa5c39e71u;},true);
    p.register_api(crt_dll,"_decode_pointer",1,[](auto& q){return q.argument(0)^0xa5c39e71u;},true);
    p.register_api(crt_dll,"_onexit",1,[](auto& q){const auto function=q.argument(0);if(!function || q.state().crt_onexit.size()>=4096)return 0u;q.state().crt_onexit.push_back(function);return function;},true);
    p.register_api(crt_dll,"_cexit",0,[run_onexit](auto& q){run_onexit(q);return 0u;},true);
    p.register_api(crt_dll,"exit",1,[run_onexit](auto& q){const auto code=q.argument(0);run_onexit(q);q.exit(code);return 0u;},true);
    p.register_api(crt_dll,"_exit",1,[](auto& q){q.exit(q.argument(0));return 0u;},true);
    p.register_api(crt_dll,"__getmainargs",5,[](auto& q){
        const auto argc=q.argument(0),argv=q.argument(1),environment=q.argument(2),wildcards=q.argument(3),startup=q.argument(4);
        if(wildcards)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"__getmainargs wildcard expansion is not implemented");
        q.memory.check(argc,4,Memory::Write);
        q.memory.check(argv,4,Memory::Write);
        q.memory.check(environment,4,Memory::Write);
        if(startup)q.memory.check(startup,4,Memory::Read);
        ensure_mainargs(q);
        const auto& state=q.state();
        const auto count=q.memory.load(state.crt_argc_data,32);
        const auto arguments=q.memory.load(state.crt_argv_data,32);
        const auto entries=q.memory.load(state.crt_environ_data,32);
        q.memory.store(argc,count,32);
        q.memory.store(argv,arguments,32);
        q.memory.store(environment,entries,32);
        return 0u;
    },true);
    p.register_api(crt_dll,"__p__environ",0,[](auto& q){
        if(!q.state().crt_environ_data)ensure_mainargs(q);
        return q.state().crt_environ_data;
    },true);
    p.register_api(crt_dll,"getenv",1,crt_getenv,true);
    p.register_api(crt_dll,"_putenv",1,[](auto& q){return crt_putenv(q,false);},true);
    p.register_api(crt_dll,"_putenv_s",2,[](auto& q){return crt_putenv(q,true);},true);
    p.register_api(crt_dll,"__p__fmode",0,[](auto& q){if(!q.state().crt_fmode)q.state().crt_fmode=q.allocate_bytes(4);return q.state().crt_fmode;},true);
    p.register_api(crt_dll,"__p__commode",0,[](auto& q){if(!q.state().crt_commode)q.state().crt_commode=q.allocate_bytes(4);return q.state().crt_commode;},true);
    p.register_api(crt_dll,"qsort",4,crt_qsort,true);
    install_guest_exception_apis(p, crt_dll);
    p.register_api(crt_dll,"_setjmp3",2,crt_nonlocal::setjmp3,true);
    p.register_api(crt_dll,"longjmp",2,crt_nonlocal::longjmp,true);
    p.register_api(crt_dll,"_set_purecall_handler",1,[](auto& q){
        return std::exchange(q.state().crt_purecall_handler,q.argument(0));
    },true);
    p.register_api(crt_dll,"_purecall",0,crt_fatal::purecall,true);
    p.register_api(crt_dll,"_amsg_exit",1,crt_fatal::amsg_exit,true);
    p.register_api(crt_dll,"strtok",2,crt_strtok,true);
#ifdef _WIN32
    p.register_api(crt_dll,"_ecvt",5,[](auto& q){return crt_decimal_conversion(q,false);},true);
    p.register_api(crt_dll,"_fcvt",5,[](auto& q){return crt_decimal_conversion(q,true);},true);
#endif
    p.register_api(crt_dll,"_clearfp",0,crt_fp_control::clearfp,true);
    p.register_api(crt_dll,"_control87",2,crt_fp_control::control87,true);
    p.register_api(crt_dll,"_controlfp_s",3,[](auto& q){
        constexpr U32 precision_mask=0x30000u;
        const auto output=q.argument(0),requested=q.argument(1),mask=q.argument(2);
        if(mask&~precision_mask)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"_controlfp_s control masks beyond x87 precision are not implemented");
        auto control=q.cpu.fp.get16(0);const auto requested_precision=requested&precision_mask;
        if(mask&precision_mask) {
            U32 native{};
            if(requested_precision==0)native=0x300u;
            else if(requested_precision==0x10000u)native=0x200u;
            else if(requested_precision==0x20000u)native=0;
            else return 22u;
            control=std::uint16_t((control&~0x300u)|native);q.cpu.fp.put16(0,control);
        }
        U32 current{};switch(control&0x300u){case 0:current=0x20000u;break;case 0x200:current=0x10000u;break;case 0x300:break;default:return 22u;}
        if(output)q.memory.store(output,current,32);return 0u;
    },true);
    p.register_api(crt_dll,"__setusermatherr",1,[](auto& q){q.state().crt_matherr=q.argument(0);return 0u;},true);
    p.register_api(crt_dll,"_configthreadlocale",1,[](auto& q){const auto requested=q.argument(0),old=q.state().crt_thread_locale;if(requested>2)return 0xffffffffu;if(requested)q.state().crt_thread_locale=requested;return old;},true);
    install_crt_streams(p, crt_dll);
#ifdef _WIN32
    install_crt_descriptor_apis(p);
#endif
    install_crt_time_apis(p);
    install_crt_error_apis(p);
    const auto add_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api(crt_dll,name,arguments,[mode,list](auto& q) {
            return crt_print_buffer(q,mode,list);
        },true);
    };
    add_print_buffer("vsprintf",3,CrtPrintBuffer::unbounded,true);
    add_print_buffer("_snprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_print_buffer("_vsnprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_print_buffer("sprintf_s",3,CrtPrintBuffer::secure,false);
    add_print_buffer("vsprintf_s",4,CrtPrintBuffer::secure,true);
    add_print_buffer("_snprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_print_buffer("_vsnprintf_s",5,CrtPrintBuffer::secure_limit,true);
    const auto add_wide_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api(crt_dll,name,arguments,[mode,list](auto& q) {
            return crt_print_buffer<true>(q,mode,list);
        },true);
    };
    add_wide_print_buffer("_snwprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_wide_print_buffer("_vsnwprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_wide_print_buffer("_snwprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_wide_print_buffer("_vsnwprintf_s",5,CrtPrintBuffer::secure_limit,true);
#ifdef _WIN32
    p.register_api(crt_dll,"sscanf",2,[](auto& q){return vc80_scanf(q,false,false);},true);
    p.register_api(crt_dll,"swscanf",2,[](auto& q){return vc80_scanf(q,true,false);},true);
    p.register_api(crt_dll,"fscanf",2,[](auto& q){return vc80_scanf(q,false,true);},true);
#endif
    p.register_api(crt_dll,"printf",1,[](auto& q){return crt_print_stream(q,true,false);},true);
    p.register_api(crt_dll,"vprintf",2,[](auto& q){return crt_print_stream(q,true,true);},true);
    p.register_api(crt_dll,"fprintf",2,[](auto& q){return crt_print_stream(q,false,false);},true);
    p.register_api(crt_dll,"vfprintf",3,[](auto& q){return crt_print_stream(q,false,true);},true);
    constexpr std::array formats{
        std::pair{"_ito", CrtFormatNumber::signed32}, std::pair{"_lto", CrtFormatNumber::signed32},
        std::pair{"_ulto", CrtFormatNumber::unsigned32}, std::pair{"_i64to", CrtFormatNumber::signed64},
        std::pair{"_ui64to", CrtFormatNumber::unsigned64},
    };
    for (const auto& [stem, type] : formats) {
        const unsigned scalar_words =
            (type == CrtFormatNumber::signed64 || type == CrtFormatNumber::unsigned64) ? 2 : 1;
        for (const bool wide : {false, true}) {
            const auto name = std::string(stem) + (wide ? 'w' : 'a');
            p.register_api(crt_dll, name, scalar_words + 2, [type, wide](auto& q) {
                return crt_format_integer(q, type, wide, false);
            }, true);
            p.register_api(crt_dll, name + "_s", scalar_words + 3, [type, wide](auto& q) {
                return crt_format_integer(q, type, wide, true);
            }, true);
        }
    }
    const auto add_ci = [&](const char* symbol, CrtMath operation) {
        p.register_api(crt_dll, symbol, 0, [operation](auto& q) {
            return crt_ci_math(q, operation);
        }, true);
    };
    p.register_api(crt_dll,"ceil",2,[](auto& q){return crt_round(q,CrtRound::ceil);},true);
    p.register_api(crt_dll,"floor",2,[](auto& q){return crt_round(q,CrtRound::floor);},true);
    p.register_api(crt_dll,"modf",3,[](auto& q){return crt_round(q,CrtRound::split);},true);
    p.register_api(crt_dll,"rand",0,[](auto& q){
        auto& seed=q.guest_thread_settings(guest_thread_handle)->crt_rand_seed;
        seed=seed*214013u+2531011u;
        return (seed>>16)&0x7fffu;
    },true);
    p.register_api(crt_dll,"srand",1,[](auto& q){
        q.guest_thread_settings(guest_thread_handle)->crt_rand_seed=arg(q,0);
        return 0u;
    },true);
    add_ci("_CIsin", CrtMath::sin);
    add_ci("_CIacos", CrtMath::acos);
    add_ci("_CIasin", CrtMath::asin);
    add_ci("_CIatan", CrtMath::atan);
    add_ci("_CIatan2", CrtMath::atan2);
    add_ci("_CIcos", CrtMath::cos);
    add_ci("_CIexp", CrtMath::exp);
    add_ci("_CIfmod", CrtMath::fmod);
    add_ci("_CIlog", CrtMath::log);
    add_ci("_CIlog10", CrtMath::log10);
    add_ci("_CIpow", CrtMath::pow);
    add_ci("_CIsqrt", CrtMath::sqrt);
    add_ci("_CItan", CrtMath::tan);
}

} // namespace

void install_crt_apis(Process& p) {
    install_crt_module(p, "msvcr80.dll");
}

}
