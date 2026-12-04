U32 crt_qsort(Process& process) {
    const auto base = process.argument(0), count = process.argument(1);
    const auto width = process.argument(2), compare = process.argument(3);
    if ((!base && count) || !width || !compare) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    if (count < 2) return 0;

    const auto bytes = std::uint64_t(count) * width;
    if (bytes > 0x100000000ull - base)
        throw GuestFault(FaultKind::memory, base, "qsort guest array wraps");
    auto& memory = process.memory;
    memory.check(base, std::size_t(bytes), Memory::Read | Memory::Write);

    const auto address = [base, width](U32 index) { return base + index * width; };
    const auto less = [&](U32 left, U32 right) {
        const std::array args{address(left), address(right)};
        return std::bit_cast<std::int32_t>(process.callback(compare, args, false)) < 0;
    };
    const auto swap = [&](U32 left, U32 right) {
        auto a = address(left), b = address(right);
        std::array<std::uint8_t, 1024> first, second;
        for (U32 remaining = width; remaining;) {
            const auto size = std::min(remaining, U32(first.size()));
            const auto a_bytes = std::span(first).first(size);
            const auto b_bytes = std::span(second).first(size);
            auto guard = memory.lock();
            memory.copy_out(a, a_bytes);
            memory.copy_out(b, b_bytes);
            memory.copy_in(a, b_bytes);
            memory.copy_in(b, a_bytes);
            a += size;
            b += size;
            remaining -= size;
        }
    };
    // In-place heapsort keeps both comparator arguments inside the guest array.
    // The x86 CRT contract leaves comparison order and equal-key order unspecified.
    const auto sift = [&](U32 root, U32 end) {
        while (root < end / 2) {
            U32 child = root * 2 + 1;
            if (child + 1 < end && less(child, child + 1)) ++child;
            if (!less(root, child)) break;
            swap(root, child);
            root = child;
        }
    };
    for (U32 root = count / 2; root > 0; --root) sift(root - 1, count);
    for (U32 end = count - 1; end > 0; --end) {
        swap(0, end);
        sift(0, end);
    }
    return 0;
}
