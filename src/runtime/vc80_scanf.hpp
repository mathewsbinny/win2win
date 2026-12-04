#ifdef _WIN32
namespace vc80_scan {
constexpr U32 input_limit = 1024 * 1024;
constexpr int eof = -1;
enum class Result { matched, mismatch, exhausted, encoding_error };

bool space(U32 ch) { return ch == ' ' || (ch >= '\t' && ch <= '\r'); }

unsigned digit(unsigned ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return 16;
}

struct Input {
    Process& process;
    U32 address;
    bool wide;
    std::FILE* file;
    U32 consumed = 0;
    std::optional<int> cached;

    int peek() {
        if (!cached) {
            if (file) cached = std::bit_cast<int>(crt_get_stream_byte(process, file));
            else {
                const auto size = wide ? 2u : 1u;
                const auto value = process.memory.load(
                    crt_string_address(address, std::uint64_t(consumed) * size), size * 8);
                cached = value ? int(value) : eof;
            }
        }
        return *cached;
    }

    int take() {
        const auto value = peek();
        if (value == eof) return eof;
        if (consumed == input_limit)
            throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 scanf input exceeds guest scan limit");
        cached.reset();
        ++consumed;
        return value;
    }

    void skip_space() {
        while (space(U32(peek()))) take();
    }

    void finish(U32 file_token) {
        if (!file) return;
        if (cached && *cached != eof && std::ungetc(*cached, file) == EOF)
            throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 fscanf could not restore stream lookahead");
        crt_sync_stream_record(process, file_token, file);
    }
};

struct Field {
    char16_t type{};
    U32 width = UINT32_MAX;
    U32 bytes = 4;
    int character_width = 0;
    bool wide_scalar = false;
    bool suppressed = false;
    bool complemented = false;
    std::vector<std::pair<char16_t, char16_t>> ranges;
};

Field read_field(std::u16string_view& format) {
    Field field;
    const auto next = [&]() -> char16_t {
        if (format.empty()) return 0;
        const auto c = format.front();
        format.remove_prefix(1);
        return c;
    };
    if (format.starts_with(u"*")) {
        next();
        field.suppressed = true;
    }
    if (!format.empty() && digit(format.front()) < 10) {
        field.width = 0;
        while (!format.empty() && digit(format.front()) < 10) {
            const auto d = digit(next());
            field.width = field.width > (UINT32_MAX - d) / 10 ? UINT32_MAX : field.width * 10 + d;
        }
    }
    while (!format.empty()) {
        if (format.starts_with(u"h")) {
            // In VC80, a second h cancels the 16-bit destination width.
            field.bytes = field.bytes == 2 ? 4 : 2;
            field.character_width = -1;
            next();
        } else if (format.starts_with(u"ll") || format.starts_with(u"I64")) {
            format.remove_prefix(format.front() == u'I' ? 3 : 2);
            field.bytes = 8;
            field.wide_scalar = true;
        } else if (format.starts_with(u"I32")) {
            format.remove_prefix(3);
            field.bytes = 4;
        } else if (format.starts_with(u"I") || format.starts_with(u"L")) {
            const auto modifier = next();
            field.wide_scalar = field.wide_scalar || modifier == u'L';
        } else if (format.starts_with(u"l") || format.starts_with(u"w")) {
            const auto modifier = next();
            field.character_width = 1;
            field.wide_scalar = field.wide_scalar || modifier == u'l';
        } else break;
    }
    field.type = next();
    if (field.type == u'[') {
        if (format.starts_with(u"^")) {
            next();
            field.complemented = true;
        }
        bool first_member = true;
        while (!format.empty() && (format.front() != u']' || first_member)) {
            const auto begin = next();
            first_member = false;
            auto end = begin;
            if (format.size() > 1 && format.front() == u'-' && format[1] != u']') {
                next();
                end = next();
            }
            field.ranges.emplace_back(std::min(begin,end), std::max(begin,end));
        }
        // VC80 also accepts the remaining format as an unterminated scan set.
        (void)next();
    }
    return field;
}

void store_scalar(Process& process, U32 output, U32 bytes, std::uint64_t value) {
    auto& memory = process.memory;
    memory.check(output, bytes, Memory::Write);
    if (bytes == 8) {
        memory.store(output, U32(value), 32);
        memory.store(output + 4, U32(value >> 32), 32);
    } else memory.store(output, U32(value), bytes * 8);
}

Result integer(Input& input, const Field& field, U32 output) {
    auto width = field.width;
    const auto take = [&] { --width; return input.take(); };
    const auto peek = [&]{return width ? input.peek() : eof;};
    if (!width) return Result::mismatch;
    const bool negative = peek() == '-';
    if (negative || peek() == '+') take();
    unsigned base = field.type == u'o' ? 8u : field.type == u'x' ||
        field.type == u'X' || field.type == u'p' ? 16u : 10u;
    bool matched = false;
    if ((base == 16 && field.type != u'p') || field.type == u'i') {
        if (peek() == '0') {
            matched = true;
            take();
            const auto marker=input.peek();
            if (marker == 'x' || marker == 'X') {
                input.take();
                if (width) --width;
                if (!width) return input.take()==eof ? Result::exhausted : Result::mismatch;
                matched = false;
                base = 16;
            } else {
                // VC80 reads the prefix lookahead even when the initial zero
                // exhausted the field width, and consumes it in that case.
                if (!width && marker!=eof) input.take();
                if (field.type == u'i') base = 8;
            }
        }
    }
    std::uint64_t number = 0;
    while (width) {
        const auto d = digit(U32(peek()));
        if (d >= base) break;
        matched = true;
        number = number * base + d;
        take();
    }
    if (!matched) return width && input.peek() == eof ? Result::exhausted : Result::mismatch;
    if (!field.suppressed) store_scalar(input.process, output,
        field.type == u'p' ? 4 : field.bytes, negative ? std::uint64_t(0) - number : number);
    return Result::matched;
}

Result floating(Input& input, const Field& field, U32 output) {
    auto width = field.width;
    const auto peek = [&]{return width ? input.peek() : eof;};
    std::string token;
    const auto take = [&] {
        --width;
        token.push_back(char(input.take()));
    };
    const auto digits = [&] {
        bool any = false;
        while (digit(U32(peek())) < 10) {
            take();
            any = true;
        }
        return any;
    };
    if (!width) return Result::mismatch;
    if (peek() == '+' || peek() == '-') take();
    bool matched = digits();
    if (peek() == '.') {
        take();
        matched = digits() || matched;
    }
    if (!matched) return width && input.peek() == eof ? Result::exhausted : Result::mismatch;
    if (peek() == 'e' || peek() == 'E') {
        take();
        if (peek() == '+' || peek() == '-') take();
        (void)digits();
    }
    if (field.suppressed) return Result::matched;

    // Work only with private host ASCII and a typed scalar scratch.
    using Float = int (__cdecl*)(float*,const char*,void*);
    using Double = int (__cdecl*)(double*,const char*,void*);
    const auto& legacy = legacy_float_runtime();
    static const auto float_read = legacy.module ?
        reinterpret_cast<Float>(::GetProcAddress(legacy.module,"_atoflt_l")) : nullptr;
    static const auto double_read = legacy.module ?
        reinterpret_cast<Double>(::GetProcAddress(legacy.module,"_atodbl_l")) : nullptr;
    if (!legacy.locale || !legacy.errno_address || !float_read || !double_read)
        throw GuestFault(FaultKind::unsupported,input.process.cpu.eip,"Windows legacy scanf decimal conversion unavailable");

    int& host_errno = *legacy.errno_address();
    const auto saved_errno = host_errno;
    if (field.wide_scalar) {
        double value = 0;
        (void)double_read(&value, token.c_str(), legacy.locale);
        host_errno = saved_errno;
        store_scalar(input.process, output, 8, std::bit_cast<std::uint64_t>(value));
    } else {
        float value = 0;
        (void)float_read(&value, token.c_str(), legacy.locale);
        host_errno = saved_errno;
        store_scalar(input.process, output, 4, std::bit_cast<U32>(value));
    }
    return Result::matched;
}

Result characters(Input& input, const Field& field, U32 output) {
    const bool character = field.type == u'c' || field.type == u'C';
    const bool scanset = field.type == u'[';
    const bool alternate = field.type == u'S' || field.type == u'C';
    const bool wide_output = field.character_width ? field.character_width > 0 : input.wide != alternate;
    const auto width = character && field.width == UINT32_MAX ? 1u : field.width;
    auto& memory = input.process.memory;
    std::vector<std::uint8_t> bytes;
    U32 matched = 0;
    for (;matched<width;++matched) {
        const auto ch = input.peek();
        if (ch == eof) break;
        if (scanset) {
            const bool found = std::any_of(field.ranges.begin(), field.ranges.end(), [ch](const auto& range) {
                return ch >= range.first && ch <= range.second;
            });
            if (found == field.complemented) break;
        } else if (!character && space(U32(ch))) break;
        input.take();
        if (field.suppressed) continue;
        if (!wide_output && ch > 255) {
            // The legacy C multibyte conversion zeroes its scratch-width
            // output on unrepresentable wide characters.
            constexpr unsigned clear_bytes = 5;
            bytes.insert(bytes.end(), clear_bytes, 0);
            memory.copy_in(output,bytes);
            crt_stream_error(input.process,EILSEQ);
            return Result::encoding_error;
        }
        bytes.push_back(std::uint8_t(ch));
        if (wide_output) bytes.push_back(std::uint8_t(U32(ch) >> 8));
    }
    if (!matched) return width && input.peek() == eof ? Result::exhausted : Result::mismatch;
    if (!field.suppressed) {
        if (!character) {
            bytes.push_back(0);
            if (wide_output) bytes.push_back(0);
        }
        memory.copy_in(output,bytes);
    }
    return Result::matched;
}

U32 run(Process& process, bool wide, bool stream) {
    const auto source = process.argument(0), format_address = process.argument(1);
    const auto narrow_format = wide ? std::string{} : process.read_string(format_address);
    auto format_storage = wide ? process.read_wstring(format_address) : std::u16string{};
    for (unsigned char byte : narrow_format) format_storage.push_back(char16_t(byte));
    std::u16string_view format = format_storage;
    auto* file = stream ? crt_stream(process, source) : nullptr;
    if (stream && !file) return UINT32_MAX;
    // Even empty formats use an input buffer in this legacy ABI.
    if (!stream && !source) throw GuestFault(FaultKind::memory, source, "VC80 scanf input is null");
    Input input{process,source,wide,file};
    U32 assignments=0, conversions=0, argument=2;
    Result result=Result::matched;
    while (!format.empty() && result==Result::matched) {
        const auto first=format.front();
        format.remove_prefix(1);
        if (space(first)) {
            input.skip_space();
            continue;
        }
        if (first==u'%') {
            const bool plain_count=format.starts_with(u"n");
            const auto field=read_field(format);
            if (!field.type) break;
            if (field.type==u'n') {
                if (!plain_count && input.consumed && input.cached && *input.cached==eof) break;
                if (!field.suppressed) store_scalar(process,process.argument(argument++),field.bytes,input.consumed);
                ++conversions;
                continue;
            }
            const auto integer_type=std::u16string_view(u"diouxXp").find(field.type)!=std::u16string_view::npos;
            const auto float_type=std::u16string_view(u"eEfgG").find(field.type)!=std::u16string_view::npos;
            const auto text_type=std::u16string_view(u"cCsS[").find(field.type)!=std::u16string_view::npos;
            if (integer_type || float_type || text_type) {
                const auto output=field.suppressed?0:process.argument(argument++);
                if (field.type!=u'[' && field.type!=u'c' && field.type!=u'C') input.skip_space();
                if (integer_type) result=integer(input,field,output);
                else if (float_type) result=floating(input,field,output);
                else result=characters(input,field,output);
                if (result==Result::matched) {
                    ++conversions;
                    if (!field.suppressed) ++assignments;
                }
                continue;
            }
            // Legacy VC80 treats an unrecognized conversion as a literal
            // and, like an escaped percent, skips preceding input whitespace.
            input.skip_space();
            const auto ch=input.peek();
            if (ch==field.type) input.take();
            else result=ch==eof?Result::exhausted:Result::mismatch;
        } else {
            const auto ch=input.peek();
            if (ch==first) input.take();
            else result=ch==eof?Result::exhausted:Result::mismatch;
        }
    }
    input.finish(source);
    return (result==Result::exhausted || result==Result::encoding_error) && !conversions ? UINT32_MAX : assignments;
}
}
#endif
