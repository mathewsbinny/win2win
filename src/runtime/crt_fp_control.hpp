namespace crt_fp_control {
constexpr U32 exception_mask = 0x0008001f;
constexpr U32 rounding_mask = 0x00000300;
constexpr U32 precision_mask = 0x00030000;
constexpr U32 infinity_mask = 0x00040000;
constexpr U32 denormal_mode_mask = 0x03000000;
constexpr U32 shared_mask = exception_mask | rounding_mask;
constexpr U32 ambiguous = 0x80000000;
constexpr std::array<U32, 6> exception_bits{0x10, 0x80000, 0x08, 0x04, 0x02, 0x01};

U32 decode_exceptions(U32 raw) {
    U32 result = 0;
    for (unsigned bit = 0; bit < exception_bits.size(); ++bit)
        if (raw & (1u << bit)) result |= exception_bits[bit];
    return result;
}

U32 encode_exceptions(U32 value) {
    U32 result = 0;
    for (unsigned bit = 0; bit < exception_bits.size(); ++bit)
        if (value & exception_bits[bit]) result |= 1u << bit;
    return result;
}

U32 x87_control(U32 word) {
    const auto precision = word & 0x0300;
    const U32 crt_precision = !precision ? 0x20000 : precision == 0x0200 ? 0x10000 : 0;
    return decode_exceptions(word) | ((word >> 2) & rounding_mask) |
        ((word << 6) & infinity_mask) | crt_precision;
}

U32 sse_control(U32 mxcsr) {
    constexpr std::array<U32, 4> denormal_modes{0, 0x02000000, 0x03000000, 0x01000000};
    const auto denormal = ((mxcsr >> 6) & 1u) | ((mxcsr >> 14) & 2u);
    return decode_exceptions(mxcsr >> 7) | ((mxcsr >> 5) & rounding_mask) |
        denormal_modes[denormal];
}

U32 control87(Process& process) {
    const auto requested = process.argument(0), mask = process.argument(1);
    x87_wait(process.cpu);
    auto& fp = process.cpu.fp;
    auto word = U32(fp.get16(0));
    auto mxcsr = fp.get32(24);
    const auto old_x87 = x87_control(word);
    const auto old_sse = sse_control(mxcsr);
    const auto update = [requested, mask](U32 current, U32 fields) {
        const auto selected = mask & fields;
        return (current & ~selected) | (requested & selected);
    };
    const auto new_x87 = update(old_x87, shared_mask | precision_mask | infinity_mask);
    const auto new_sse = update(old_sse, shared_mask | denormal_mode_mask);
    if (new_x87 != old_x87) {
        const U32 precision = (new_x87 & 0x20000) ? 0 : (new_x87 & 0x10000) ? 0x0200 : 0x0300;
        word = (word & ~0x1f3fu) | encode_exceptions(new_x87) | precision |
            ((new_x87 & rounding_mask) << 2) | ((new_x87 & infinity_mask) >> 6);
        fp.put16(0, std::uint16_t(word));
        x87_wait(process.cpu);
    }
    if (new_sse != old_sse) {
        constexpr std::array<U32, 4> denormal_modes{0, 0x8040, 0x0040, 0x8000};
        // VC80 reloads MXCSR with cleared sticky flags when its control bits change.
        mxcsr = (mxcsr & ~0xffffu) | (encode_exceptions(new_sse) << 7) |
            ((new_sse & rounding_mask) << 5) | denormal_modes[new_sse >> 24];
        fp.put32(24, mxcsr);
    }
    const auto x87 = x87_control(word);
    const auto sse = sse_control(mxcsr);
    return x87 | sse | (((x87 ^ sse) & shared_mask) ? ambiguous : 0u);
}

U32 clearfp(Process& process) {
    const auto status = decode_exceptions(process.cpu.fp.get16(2));
    x87_clear(process.cpu);
    process.cpu.fp.put32(24, process.cpu.fp.get32(24) & ~0x3fu);
    return status;
}
}
