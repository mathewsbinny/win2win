namespace vc80_string {

constexpr U32 bytes_in_union = 16, object_bytes = 28;
constexpr U32 storage_offset = 4, size_offset = 20, capacity_offset = 24;
constexpr U32 npos = 0xffffffffu;

struct String {
    U32 object, data, length, capacity, unit;
    bool on_heap() const { return capacity >= bytes_in_union / unit; }
};

String view(Process& process, U32 object, U32 unit) {
    auto& memory = process.memory;
    memory.check(object, object_bytes, Memory::Read);
    const auto length = memory.load(object + size_offset, 32);
    const auto capacity = memory.load(object + capacity_offset, 32);
    const auto inline_capacity = bytes_in_union / unit - 1;
    if (capacity < inline_capacity || length > capacity ||
        (std::uint64_t(capacity) + 1) * unit > guest_heap_max_block_size)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "invalid VC80 basic_string length or capacity");
    const auto storage = object + storage_offset;
    const auto data = capacity == inline_capacity ? storage : memory.load(storage, 32);
    if (!data) throw GuestFault(FaultKind::memory, data, "null VC80 basic_string storage");
    memory.check(data, (length + 1) * unit, Memory::Read);
    return {object, data, length, capacity, unit};
}

U32 address(U32 pointer, U32 index, U32 unit) {
    return crt_string_address(pointer, std::uint64_t(index) * unit);
}

U32 length_of(Process& process, U32 input, U32 unit) {
    if (unit == 1) return process.memory.c_string_length(input);
    for (U32 length = 0;; ++length)
        if (!process.memory.load(address(input, length, unit), 16)) return length;
}

void initialize(Process& process, U32 object, U32 unit) {
    auto& memory = process.memory;
    memory.check(object, object_bytes, Memory::Write);
    memory.store(object + storage_offset, 0, unit * 8);
    memory.store(object + size_offset, 0, 32);
    memory.store(object + capacity_offset, bytes_in_union / unit - 1, 32);
}

void release(Process& process, U32 pointer) {
    if (!heap_free(process, crt_heap(process), 0, pointer))
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string does not own its CRT allocation");
}

U32 allocate(Process& process, U32 bytes) {
    if (const auto pointer = crt_allocate(process, bytes)) return pointer;
    throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string allocation requires C++ exception delivery");
}

template<class Write>
void mutate(Process& process, const String& target, U32 length, Write&& write) {
    auto& memory = process.memory;
    memory.check(target.object, object_bytes, Memory::Write);
    if ((std::uint64_t(length) + 1) * target.unit > guest_heap_max_block_size)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string capacity exceeds guest heap");
    auto data = target.data;
    auto capacity = target.capacity;
    const bool grows = length > target.capacity;
    if (grows) {
        const auto max_capacity = guest_heap_max_block_size / target.unit - 1;
        const auto rounded = length | (bytes_in_union / target.unit - 1);
        const auto growth = rounded / 3 < capacity / 2 ? capacity + capacity / 2 : rounded;
        capacity = std::max(length, std::min(growth, max_capacity));
        data = allocate(process, (capacity + 1) * target.unit);
    }
    try {
        memory.check(data, (length + 1) * target.unit, Memory::Write);
        write(data, grows);
        memory.store(address(data, length, target.unit), 0, target.unit * 8);
    } catch (...) {
        if (grows) (void)heap_free(process, crt_heap(process), 0, data);
        throw;
    }
    if (grows) {
        memory.store(target.object + storage_offset, data, 32);
        memory.store(target.object + capacity_offset, capacity, 32);
    }
    memory.store(target.object + size_offset, length, 32);
    if (grows && target.on_heap()) release(process, target.data);
}

U32 assign(Process& process, U32 object, U32 unit, U32 input, U32 count, bool append = false) {
    const auto target = view(process, object, unit);
    const auto prefix = append ? target.length : 0;
    if (count > npos - prefix)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string length overflows");
    auto& memory = process.memory;
    if (count) memory.check(input, std::uint64_t(count) * unit, Memory::Read);
    mutate(process, target, prefix + count, [&](U32 data, bool grows) {
        if (grows && prefix) memory.move_bytes(data, target.data, prefix * unit);
        if (count) memory.move_bytes(address(data, prefix, unit), input, count * unit);
    });
    return object;
}

U32 construct_copy(Process& process, U32 object, U32 unit, U32 other) {
    if (object == other)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string self copy construction");
    const auto source = view(process, other, unit);
    initialize(process, object, unit);
    return assign(process, object, unit, source.data, source.length);
}

U32 erase_or_replace(Process& process, U32 object, U32 position, U32 remove, U32 insert, U32 value) {
    constexpr U32 unit = 1;
    const auto target = view(process, object, unit);
    if (position > target.length)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string position requires C++ exception delivery");
    remove = std::min(remove, target.length - position);
    const auto remaining = target.length - remove;
    if (insert > npos - remaining)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 basic_string replacement length overflows");
    auto& memory = process.memory;
    const auto tail = target.length - position - remove;
    mutate(process, target, remaining + insert, [&](U32 data, bool grows) {
        if (grows && position) memory.move_bytes(data, target.data, position);
        if (tail) memory.move_bytes(address(data, position + insert, unit),
            address(target.data, position + remove, unit), tail);
        if (insert) memory.fill(address(data, position, unit), insert, std::uint8_t(value));
    });
    return object;
}

U32 find(Process& process, U32 object, U32 input, U32 position, U32 count) {
    const auto target = view(process, object, 1);
    if (position > target.length || count > target.length - position) return npos;
    if (!count) return position;
    for (auto cursor = position; cursor <= target.length - count; ++cursor)
        if (!process.memory.compare_bytes(address(target.data, cursor, 1), input, count)) return cursor;
    return npos;
}

U32 exchange(Process& process, U32 left, U32 right) {
    if (left == right) return 0;
    auto& memory = process.memory;
    constexpr auto size = object_bytes - storage_offset;
    const auto a = crt_string_address(left, storage_offset);
    const auto b = crt_string_address(right, storage_offset);
    memory.check(a, size, Memory::Read | Memory::Write);
    memory.check(b, size, Memory::Read | Memory::Write);
    std::array<std::uint8_t, size> first{}, second{};
    memory.copy_out(a, first);
    memory.copy_out(b, second);
    memory.copy_in(a, second);
    memory.copy_in(b, first);
    return 0;
}

U32 write_iterator(Process& process, U32 output, U32 owner, U32 pointer) {
    process.memory.check(output, 8, Memory::Write);
    process.memory.store(output, owner, 32);
    process.memory.store(output + 4, pointer, 32);
    return output;
}

U32 erase_iterators(Process& process, U32 object) {
    const auto target = view(process, object, 1);
    const auto output = process.argument(0);
    const auto first = process.argument(2), last = process.argument(4);
    if (process.argument(1) != object || process.argument(3) != object ||
        first < target.data || last < first || last - target.data > target.length)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "invalid VC80 basic_string iterator range");
    process.memory.check(output, 8, Memory::Write);
    (void)erase_or_replace(process, object, first - target.data, last - first, 0, 0);
    return write_iterator(process, output, object, first);
}

void install(Process& process) {
    constexpr auto dll = "msvcp80.dll";
    const std::string narrow = "basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@";
    const std::string wide = "basic_string@_WU?$char_traits@_W@std@@V?$allocator@_W@2@@std@@";
    const auto add = [&](const std::string& symbol, unsigned args, auto function) {
        // x86 non-varargs thiscall uses ECX for this and callee-pops its
        // explicit stack arguments. The normal stdcall cleanup supplies that ABI.
        process.register_api(dll, symbol, args, [function](auto& q){return function(q,q.cpu.r[ECX]);});
    };
    for (const auto unit : {1u, 2u}) {
        const auto& type = unit == 1 ? narrow : wide;
        add("??0?$" + type + "QAE@XZ", 0, [unit](auto& q,U32 self){
            initialize(q,self,unit);return self;
        });
        add("??0?$" + type + "QAE@ABV01@@Z", 1, [unit](auto& q,U32 self){
            return construct_copy(q,self,unit,q.argument(0));
        });
        add("??1?$" + type + "QAE@XZ", 0, [unit](auto& q,U32 self){
            const auto old=view(q,self,unit);
            q.memory.check(self,object_bytes,Memory::Write);
            if (old.on_heap()) release(q,old.data);
            initialize(q,self,unit);
            return 0u;
        });
        add("??4?$" + type + (unit == 1 ? "QAEAAV01@PBD@Z" : "QAEAAV01@PB_W@Z"), 1, [unit](auto& q,U32 self){
            const auto input=q.argument(0);
            return assign(q,self,unit,input,length_of(q,input,unit));
        });
    }
    add("??0?$" + narrow + "QAE@PBD@Z", 1, [](auto& q,U32 self){
        const auto input=q.argument(0), length=length_of(q,input,1);
        initialize(q,self,1);
        return assign(q,self,1,input,length);
    });
    add("??4?$" + narrow + "QAEAAV01@ABV01@@Z", 1, [](auto& q,U32 self){
        const auto other=q.argument(0);
        if (self==other) return self;
        const auto source=view(q,other,1);
        return assign(q,self,1,source.data,source.length);
    });
    for (const auto append : {false,true}) {
        add((append ? "?append@?$" : "?assign@?$") + narrow + "QAEAAV12@PBD@Z", 1, [append](auto& q,U32 self){
            const auto input=q.argument(0);
            return assign(q,self,1,input,length_of(q,input,1),append);
        });
    }
    add("?clear@?$" + narrow + "QAEXXZ", 0, [](auto& q,U32 self){
        (void)assign(q,self,1,0,0);return 0u;
    });
    add("?erase@?$" + narrow + "QAEAAV12@II@Z", 2, [](auto& q,U32 self){
        return erase_or_replace(q,self,q.argument(0),q.argument(1),0,0);
    });
    add("?replace@?$" + narrow + "QAEAAV12@IIID@Z", 4, [](auto& q,U32 self){
        return erase_or_replace(q,self,q.argument(0),q.argument(1),q.argument(2),q.argument(3));
    });
    add("?find@?$" + narrow + "QBEIPBDII@Z", 3, [](auto& q,U32 self){
        return find(q,self,q.argument(0),q.argument(1),q.argument(2));
    });
    add("?swap@?$" + narrow + "QAEXAAV12@@Z", 1, [](auto& q,U32 self){
        return exchange(q,self,q.argument(0));
    });
    const std::string iterator_abi = "QAE?AV?$_String_iterator@DU?$char_traits@D@std@@V?$allocator@D@2@@2@";
    for (const auto end : {false,true}) {
        add((end ? "?end@?$" : "?begin@?$") + narrow + iterator_abi + "XZ", 1, [end](auto& q,U32 self){
            const auto str=view(q,self,1);
            return write_iterator(q,q.argument(0),self,address(str.data,end?str.length:0,1));
        });
    }
    add("?erase@?$" + narrow + iterator_abi + "V32@0@Z", 5, erase_iterators);
    add("?allocate@?$allocator@D@std@@QAEPADIPBX@Z", 2, [](auto& q,U32){return allocate(q,q.argument(0));});
    add("?deallocate@?$allocator@D@std@@QAEXPADI@Z", 2, [](auto& q,U32){
        release(q,q.argument(0));return 0u;
    });
    constexpr std::array<std::uint8_t,4> npos_bytes{0xff,0xff,0xff,0xff};
    process.register_data(dll, "?npos@?$" + narrow + "2IB", npos_bytes);
}
}
