struct CxxEhTargets {
    Address registration;
    std::vector<std::pair<Address, const char*>> funclets;
};

std::optional<Address> cxx_metadata(const Image& image, Address handler) {
    auto code = image.code(handler);
    for (unsigned i = 0; i < 4 && !code.empty() && code.front() == 0x90; ++i)
        code = code.subspan(1);
    if (code.size() < 10 || code[0] != 0xb8 || code[5] != 0xe9) return {};
    const auto address = seh_word(code,1);
    const auto data = image.offset(address,36);
    if (!data) return {};
    const auto metadata = std::span(image.bytes).subspan(*data,36);
    if ((seh_word(metadata,0) & 0x1fffffffu) != 0x19930522u) return {};
    return address;
}

std::optional<Address> cxx_continuation(const Image& image, const Decoder& decoder, Address current) {
    for (unsigned step = 0; step < 64; ++step) {
        const auto decoded = decoder.decode(image.code(current),current);
        if (!decoded) return {};
        const auto& ins = *decoded;
        if (ins.bytes.size() == 5 && ins.bytes[0] == 0xb8) {
            const auto next = decoder.decode(image.code(ins.next()),ins.next());
            const auto destination = seh_word(ins.bytes,1);
            if (next && next->flow == Flow::ret && !image.code(destination).empty())
                return destination;
        }
        if (ins.flow != Flow::normal && ins.flow != Flow::call) return {};
        current = ins.next();
    }
    return {};
}

std::optional<CxxEhTargets> cxx_eh_targets(const Image& image, const Decoder& decoder, const Graph& graph,
                                           Address pc, const std::set<Address>& loader_slots) {
    const auto call = graph.instructions.find(pc);
    if (call == graph.instructions.begin() || call == graph.instructions.end() || !call->second.target)
        return {};
    const auto code = image.code(*call->second.target);
    constexpr std::array<std::uint8_t, 15> prolog{0x6a,0xff,0x50,0x64,0xa1,0,0,0,0,0x50,0x8b,0x44,0x24,0x0c,0x64};
    if (code.size() < prolog.size() || !std::equal(prolog.begin(), prolog.end(), code.begin()))
        return {};
    const auto previous = std::prev(call);
    const auto& load = previous->second;
    if (load.next() != pc || load.bytes.size() != 5 || load.bytes[0] != 0xb8) return {};
    const auto registration = seh_word(load.bytes, 1);
    const auto info = cxx_metadata(image, registration);
    if (!info) return {};
    const auto metadata = std::span(image.bytes).subspan(*image.offset(*info,36),36);
    const auto states = seh_word(metadata,4), unwind = seh_word(metadata,8);
    const auto try_count = seh_word(metadata,12), tries = seh_word(metadata,16);
    if (states > 1024 || try_count > 1024) return {};
    const auto unwind_file = states ? image.offset(unwind,states*8) : std::optional<std::size_t>{0};
    const auto tries_file = try_count ? image.offset(tries,try_count*20) : std::optional<std::size_t>{0};
    if (!unwind_file || !tries_file) return {};
    CxxEhTargets result{registration,{}};
    for (std::uint32_t state = 0; state < states; ++state) {
        const auto row=std::span(image.bytes).subspan(*unwind_file+state*8,8);
        const auto next=seh_word(row,0);
        if (next!=UINT32_MAX && next>=state) return {};
        if (seh_word(row,4)) {
            const auto action=readonly_pointer(image,unwind+state*8+4,loader_slots);
            if (!action) return {};
            result.funclets.emplace_back(*action,"cxx_unwind_static");
        }
    }
    for (std::uint32_t index = 0; index < try_count; ++index) {
        const auto row=std::span(image.bytes).subspan(*tries_file+index*20,20);
        const auto catches=seh_word(row,12), handlers=seh_word(row,16);
        if (catches > 1024 || !image.offset(handlers,catches*16)) return {};
        for (std::uint32_t i = 0; i < catches; ++i) {
            const auto action=readonly_pointer(image,handlers+i*16+12,loader_slots);
            if (!action) return {};
            result.funclets.emplace_back(*action,"cxx_catch_static");
            if (const auto target = cxx_continuation(image,decoder,*action))
                result.funclets.emplace_back(*target,"cxx_continuation_static");
        }
    }
    return result;
}
