namespace vc80_exception {
constexpr const char* dll = "msvcr80.dll";
constexpr U32 message_offset = 4, owned_offset = 8, object_size = 12;

U32 copy_message(Process& process, U32 source) {
    if (!source) return 0;
    const auto message = process.read_string(source, 1u << 20);
    const auto count = U32(message.size() + 1);
    const auto buffer = crt_allocate(process, count);
    if (!buffer)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip,
                         "VC80 exception message allocation failure requires guest C++ exception delivery");
    process.memory.copy_in(buffer, std::span(
        reinterpret_cast<const std::uint8_t*>(message.c_str()), count));
    return buffer;
}

U32 construct(Process& process, U32 table, U32 message, bool owned) {
    const auto self = process.cpu.r[ECX];
    process.memory.check(self, object_size, Memory::Write);
    if (owned) message = copy_message(process, message);
    process.memory.store(self, table, 32);
    process.memory.store(self + message_offset, message, 32);
    process.memory.store(self + owned_offset, owned, 32);
    return self;
}

void release(Process& process, U32 pointer) {
    if (pointer && !heap_free(process, crt_heap(process), 0, pointer))
        throw GuestFault(FaultKind::memory, pointer, "invalid VC80 CRT exception heap pointer");
}

void destroy(Process& process, U32 table) {
    const auto self = process.cpu.r[ECX];
    process.memory.check(self, object_size, Memory::Read | Memory::Write);
    if (process.memory.load(self + owned_offset, 32))
        release(process, process.memory.load(self + message_offset, 32));
    process.memory.store(self, table, 32);
}

void install(Process& process) {
    constexpr char fallback[] = "Unknown exception";
    constexpr U32 table_size = 8;
    std::array<std::uint8_t, table_size + sizeof(fallback)> data{};
    std::copy_n(fallback, sizeof(fallback), data.begin() + table_size);
    const auto table = process.register_data(dll, "??_7exception@std@@6B@", data);
    process.register_api(dll, "?what@exception@std@@UBEPBDXZ", 0,
        [table](Process& guest) {
            const auto field = crt_string_address(guest.cpu.r[ECX], message_offset);
            const auto message = guest.memory.load(field, 32);
            return message ? message : table + table_size;
        });
    process.register_api(dll, "Win2Win::VC80ExceptionDeletingDestructor", 1,
        [table](Process& guest) {
            const auto self = guest.cpu.r[ECX];
            const auto flags = guest.argument(0);
            if (flags & 2)
                throw GuestFault(FaultKind::unsupported, guest.cpu.eip, "VC80 exception array deletion");
            destroy(guest, table);
            if (flags & 1) release(guest, self);
            return self;
        });
    process.memory.store(table, process.resolve(dll, "Win2Win::VC80ExceptionDeletingDestructor", false), 32);
    process.memory.store(table + 4, process.resolve(dll, "?what@exception@std@@UBEPBDXZ", false), 32);

    process.register_api(dll, "??0exception@std@@QAE@XZ", 0,
        [table](Process& guest) { return construct(guest, table, 0, false); });
    process.register_api(dll, "??0exception@std@@QAE@ABQBD@Z", 1,
        [table](Process& guest) {
            return construct(guest, table, guest.memory.load(guest.argument(0), 32), true);
        });
    process.register_api(dll, "??0exception@std@@QAE@ABQBDH@Z", 2,
        [table](Process& guest) {
            return construct(guest, table, guest.memory.load(guest.argument(0), 32), false);
        });
    process.register_api(dll, "??0exception@std@@QAE@ABV01@@Z", 1,
        [table](Process& guest) {
            const auto source = guest.argument(0);
            guest.memory.check(source, object_size, Memory::Read);
            return construct(guest, table, guest.memory.load(source + message_offset, 32),
                             guest.memory.load(source + owned_offset, 32) != 0);
        });
    process.register_api(dll, "??1exception@std@@UAE@XZ", 0,
        [table](Process& guest) {
            destroy(guest, table);
            return 0;
        });
    process.register_api(dll, "?_type_info_dtor_internal_method@type_info@@QAEXXZ", 0,
        [](Process& guest) {
            const auto cache = crt_string_address(guest.cpu.r[ECX], 4);
            guest.memory.check(cache, 4, Memory::Read | Memory::Write);
            release(guest, guest.memory.load(cache, 32));
            guest.memory.store(cache, 0, 32);
            return 0;
        });

    process.register_api(dll, "?set_terminate@@YAP6AXXZP6AXXZ@Z", 1,
        [](Process& guest) {
            auto& handler = guest.guest_thread_settings(guest_thread_handle)->crt_terminate_handler;
            const auto previous = handler;
            handler = guest.argument(0);
            return previous;
        }, true);
    process.register_api(dll, "?terminate@@YAXXZ", 0,
        [](Process& guest) {
            const auto handler = guest.guest_thread_settings(guest_thread_handle)->crt_terminate_handler;
            if (handler) (void)guest.callback(handler, {}, false);
            if (!guest.exited()) {
                crt_fatal::write_stderr(guest, crt_fatal::message(10));
                guest.exit(3, false);
            }
            return 0;
        }, true);
}
}
