#include "ole_internal.hpp"
#include "win2win/process.hpp"


namespace wr::ole_detail {
namespace {
U32 proxy_method(Process& process, U32 object, unsigned slot) {
    const auto table = process.memory.load(object, 32);
    const auto address = std::uint64_t(table) + slot * 4;
    if (!table || address + 4 > 0x100000000ull)
        throw GuestFault(FaultKind::memory, object, "invalid guest COM vtable");
    return process.memory.load(U32(address), 32);
}

U32 set_proxy_blanket(Process& process, U32 security_iid) {
    const auto proxy = process.argument(0);
    if (!proxy) return invalid_argument;

    struct OutInterface {
        Process& process;
        U32 address;
        ~OutInterface() { process.memory.release(address); }
    } out{process, process.allocate_bytes(sizeof(U32))};
    process.memory.store(out.address, 0, 32);
    const std::array<U32,3> query{proxy, security_iid, out.address};
    const auto status = process.callback(proxy_method(process, proxy, 0), query);
    if (process.exited() || (status & 0x80000000u)) return status;

    const auto security = process.memory.load(out.address, 32);
    if (!security) return com_invalid_pointer;
    const std::array<U32,9> setup{security, proxy, process.argument(1), process.argument(2),
                                 process.argument(3), process.argument(4), process.argument(5),
                                 process.argument(6), process.argument(7)};
    const auto blanket_status = process.callback(proxy_method(process, security, 4), setup);
    if (!process.exited()) {
        const std::array<U32,1> release{security};
        (void)process.callback(proxy_method(process, security, 2), release);
    }
    return blanket_status;
}

}

void install_proxy_security(Process& process) {
    const auto iid = process.allocate_bytes(iid_client_security.size(), Memory::Read);
    process.memory.initialize(iid, iid_client_security);
    process.register_api("ole32.dll", "CoSetProxyBlanket", 8, [iid](Process& guest) {
        return set_proxy_blanket(guest, iid);
    });
}

} // namespace wr::ole_detail
