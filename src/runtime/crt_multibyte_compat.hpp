U32 crt_set_multibyte_cp(Process& process) {
    const auto requested = std::int32_t(process.argument(0));
    U32 code_page = 0;
    // The guest ANSI and OEM code pages are 1252 and 437 respectively.
    // The C locale and these pages have no multibyte lead bytes.
    if (requested != 0 && requested != -2 && requested != -3 && requested != -4) {
#ifdef _WIN32
        CPINFO information{};
        if (requested < 0 || !::GetCPInfo(U32(requested), &information)) {
#else
        if (requested != 1252 && requested != 437) {
#endif
            process.memory.store(process.guest_errno_address(), EINVAL, 32);
            return UINT32_MAX;
        }
#ifdef _WIN32
        if (information.MaxCharSize == 2) code_page = U32(requested);
#endif
    }
    process.state().crt_multibyte_cp = code_page;
    return 0;
}

bool crt_multibyte_lead(U32 code_page, U32 byte) {
#ifdef _WIN32
    return code_page && ::IsDBCSLeadByteEx(code_page, BYTE(byte));
#else
    return false;
#endif
}

U32 crt_compare_multibyte(Process& process) {
    const U32 left = process.argument(0), right = process.argument(1);
    if (!left || !right) {
        (void)crt_invalid_parameter(process, EINVAL);
        return INT32_MAX;
    }
    const U32 code_page = process.state().crt_multibyte_cp;
    const auto next = [&](U32 pointer, std::uint64_t& offset) -> U32 {
        const U32 first = process.memory.load(crt_string_address(pointer, offset++), 8);
        if (!crt_multibyte_lead(code_page, first)) return first;
        const U32 trail = process.memory.load(crt_string_address(pointer, offset++), 8);
        return trail ? (first << 8) | trail : 0;
    };
    std::uint64_t left_offset = 0, right_offset = 0;
    for (;;) {
        const U32 a = next(left, left_offset), b = next(right, right_offset);
        if (a != b) return a < b ? UINT32_MAX : 1;
        if (!a) return 0;
    }
}

U32 crt_copy_multibyte(Process& process) {
    const U32 code_page = process.state().crt_multibyte_cp;
    if (!code_page) return crt_secure_string_copy(process, CrtSecureString::limited);

    const U32 destination = process.argument(0), capacity = process.argument(1);
    const U32 source = process.argument(2), count = process.argument(3);
    if (!destination && !capacity && !count) return 0;
    if (!destination || !capacity) return crt_invalid_parameter(process, EINVAL);

    const auto store = [&](U32 offset, U32 byte) {
        process.memory.store(crt_string_address(destination, offset), byte, 8);
    };
    if (!count || !source) {
        store(0, 0);
        return count ? crt_invalid_parameter(process, EINVAL) : 0;
    }
    const auto load = [&](U32 offset) {
        return process.memory.load(crt_string_address(source, offset), 8);
    };
    U32 offset = 0, last_start = 0;
    while (offset < count && offset < capacity) {
        last_start = offset;
        const U32 first = load(offset);
        if (crt_multibyte_lead(code_page, first)) {
            const U32 trail = offset + 1 < count ? load(offset + 1) : 0;
            if (!trail) {
                store(offset, 0);
                if (offset + 1 < capacity) store(offset + 1, 0);
                process.memory.store(process.guest_errno_address(), EILSEQ, 32);
                return EILSEQ;
            }
            store(offset++, first);
            if (offset == capacity) break;
            store(offset++, trail);
        } else {
            store(offset++, first);
            if (!first) return 0;
        }
    }
    if (offset < capacity) {
        store(offset, 0);
        return 0;
    }
    if (count == UINT32_MAX) {
        store(last_start, 0);
        return 80; // STRUNCATE
    }
    store(0, 0);
    return crt_invalid_parameter(process, ERANGE);
}

U32 crt_wcsrtombs_c_locale(Process& process) {
    const U32 result = process.argument(0), destination = process.argument(1);
    const U32 capacity = process.argument(2), source_slot = process.argument(3);
    const U32 count = process.argument(4);
    const auto set_result = [&](U32 bytes) {
        if (result) process.memory.store(result, bytes, 32);
    };
    set_result(UINT32_MAX);
    if (bool(destination) != bool(capacity)) return crt_invalid_parameter(process, EINVAL);
    if (destination) process.memory.store(destination, 0, 8);
    if (!source_slot) return crt_invalid_parameter(process, EINVAL);
    const U32 source = process.memory.load(source_slot, 32);
    if (!source) return crt_invalid_parameter(process, EINVAL);

    // VC80's default C locale converts U+0000 through U+00FF directly.
    // That single-byte encoding leaves the caller's restart state untouched.
    const auto wide = [&](U32 offset) {
        return process.memory.load(crt_string_address(source, std::uint64_t(offset) * 2), 16);
    };
    const U32 limit = destination ? std::min(count, capacity - 1) : UINT32_MAX;
    U32 length = 0;
    bool ended = false;
    for (; length < limit; ++length) {
        const U32 character = wide(length);
        if (!character) {
            ended = true;
            break;
        }
        if (character > 255) {
            if (destination) {
                process.memory.store(destination, 0, 8);
                process.memory.store(source_slot, crt_string_address(source, std::uint64_t(length) * 2), 32);
            }
            process.memory.store(process.guest_errno_address(), EILSEQ, 32);
            return EILSEQ;
        }
        if (destination) process.memory.store(crt_string_address(destination, length), character, 8);
    }
    if (destination) {
        if (!ended && length < count) {
            ended = !wide(length);
            if (!ended && count != UINT32_MAX) {
                process.memory.store(destination, 0, 8);
                return crt_invalid_parameter(process, ERANGE);
            }
        }
        process.memory.store(crt_string_address(destination, length), 0, 8);
        process.memory.store(source_slot, ended ? 0 : crt_string_address(source, std::uint64_t(length) * 2), 32);
    }
    set_result(length + 1);
    return 0;
}

void install_crt_multibyte(Process& process) {
    process.register_api("msvcr80.dll", "_getmbcp", 0, [](auto& q) { return q.state().crt_multibyte_cp; }, true);
    process.register_api("msvcr80.dll", "_setmbcp", 1, crt_set_multibyte_cp, true);
    process.register_api("msvcr80.dll", "_mbscmp", 2, crt_compare_multibyte, true);
    process.register_api("msvcr80.dll", "_mbsnbcpy_s", 4, crt_copy_multibyte, true);
    process.register_api("msvcr80.dll", "wcsrtombs_s", 6, crt_wcsrtombs_c_locale, true);
}
