#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <cstring>

namespace wr {
namespace {
constexpr std::size_t buffer_limit = 16 * 1024 * 1024;

struct IpAddress32 {
    U32 next;
    IP_ADDRESS_STRING address;
    IP_MASK_STRING mask;
    U32 context;
};
struct AdapterInfo32 {
    U32 next, combo_index;
    decltype(IP_ADAPTER_INFO::AdapterName) name;
    decltype(IP_ADAPTER_INFO::Description) description;
    U32 address_length;
    decltype(IP_ADAPTER_INFO::Address) address;
    U32 index, type, dhcp_enabled, current;
    IpAddress32 ip, gateway, dhcp_server;
    U32 have_wins;
    IpAddress32 primary_wins, secondary_wins;
    std::int32_t lease_obtained, lease_expires;
};

struct SocketAddress32 { U32 address; std::int32_t length; };
struct alignas(8) AddressNode32 {
    U32 length, flags, next;
    SocketAddress32 socket;
    U32 padding;
};
struct alignas(8) Prefix32 {
    U32 length, flags, next;
    SocketAddress32 socket;
    U32 prefix_length;
};
struct alignas(8) Unicast32 {
    U32 length, flags, next;
    SocketAddress32 socket;
    U32 prefix_origin, suffix_origin, dad_state, valid_lifetime, preferred_lifetime, lease_lifetime;
    std::uint8_t prefix_length, padding[3];
};
struct DnsSuffix32 { U32 next; decltype(IP_ADAPTER_DNS_SUFFIX::String) value; };
struct alignas(8) AdapterAddresses32 {
    U32 length, index, next, name, unicast, anycast, multicast, dns_servers;
    U32 dns_suffix, description, friendly_name;
    decltype(IP_ADAPTER_ADDRESSES::PhysicalAddress) physical_address;
    U32 physical_address_length, flags, mtu, type, oper_status, ipv6_index;
    U32 zone_indices[16], prefix;
    std::uint64_t transmit_speed, receive_speed;
    U32 wins_servers, gateways, ipv4_metric, ipv6_metric;
    std::uint64_t luid;
    SocketAddress32 dhcp_v4;
    U32 compartment;
    GUID network_guid;
    U32 connection_type, tunnel_type;
    SocketAddress32 dhcp_v6;
    decltype(IP_ADAPTER_ADDRESSES::Dhcpv6ClientDuid) dhcp_v6_duid;
    std::uint8_t duid_padding[2];
    U32 dhcp_v6_duid_length, dhcp_v6_iaid, dns_suffixes, padding2;
};

struct IcmpOptions32 { std::uint8_t ttl, tos, flags, size; U32 data; };
struct IcmpReply32 {
    U32 address, status, round_trip_time;
    std::uint16_t data_size, reserved;
    U32 data;
    IcmpOptions32 options;
};

static_assert(sizeof(IpAddress32) == 40);
static_assert(sizeof(AdapterInfo32) == 640 && offsetof(AdapterInfo32, lease_obtained) == 632);
static_assert(sizeof(AddressNode32) == 24 && sizeof(Prefix32) == 24 && sizeof(Unicast32) == 48);
static_assert(sizeof(DnsSuffix32) == 516);
static_assert(sizeof(AdapterAddresses32) == 376 && offsetof(AdapterAddresses32, dns_suffixes) == 368);
static_assert(sizeof(IcmpReply32) == 28 && sizeof(IcmpOptions32) == 8);

// Build a guest-sized result first so a short buffer cannot receive a partial
// list. Only pointers in this snapshot are rebased into the caller's buffer.
class Snapshot {
public:
    explicit Snapshot(U32 address) : base(address) {}

    template<class T> std::size_t reserve() { return reserve(sizeof(T), alignof(T)); }
    template<class T> void put(std::size_t at, const T& value) {
        std::memcpy(bytes.data() + at, &value, sizeof(T));
    }
    U32 append(const void* data, std::size_t size, std::size_t alignment = 1) {
        if (!data) return 0;
        const auto at = reserve(size, alignment);
        if (size) std::memcpy(bytes.data() + at, data, size);
        return pointer(at);
    }
    template<class Char> U32 text(const Char* value) {
        if (!value) return 0;
        const auto len = std::char_traits<Char>::length(value) + 1;
        return append(value, len * sizeof(Char), alignof(Char));
    }
    U32 pointer(std::size_t at) const {
        const auto absolute = std::uint64_t(base) + at;
        if (absolute > UINT32_MAX) throw GuestFault(FaultKind::memory, base, "IP Helper output wraps");
        return U32(absolute);
    }

    std::vector<std::uint8_t> bytes;

private:
    U32 base;
    std::size_t reserve(std::size_t size, std::size_t alignment) {
        const auto at = (bytes.size() + alignment - 1) & ~(alignment - 1);
        if (at > buffer_limit || size > buffer_limit - at) throw std::bad_alloc();
        bytes.resize(at + size);
        return at;
    }
};

template<class T, class Fill>
U32 collect_adapters(const Fill& fill, std::vector<std::uint8_t>& buffer) {
    ULONG required = 0;
    DWORD result = fill(static_cast<T*>(nullptr), &required);
    for (unsigned attempt = 0; result == ERROR_BUFFER_OVERFLOW && attempt < 4; ++attempt) {
        if (!required || required > buffer_limit) return ERROR_NOT_ENOUGH_MEMORY;
        buffer.resize(required);
        result = fill(reinterpret_cast<T*>(buffer.data()), &required);
    }
    return result;
}

U32 write_adapters(Process& p, U32 address, U32 size_address, U32 capacity, const Snapshot& result) {
    if (!address || capacity < result.bytes.size()) {
        p.memory.store(size_address, U32(result.bytes.size()), 32);
        return ERROR_BUFFER_OVERFLOW;
    }
    p.memory.copy_in(address, result.bytes);
    return ERROR_SUCCESS;
}

IpAddress32 ip_address(Snapshot& result, const IP_ADDR_STRING& native) {
    IpAddress32 node{0, native.IpAddress, native.IpMask, native.Context};
    auto* link = &node.next;
    std::size_t prior{};
    IpAddress32 entry{};
    for (auto* item = native.Next; item; item = item->Next) {
        const auto offset = result.reserve<IpAddress32>();
        *link = result.pointer(offset);
        if (link == &entry.next) result.put(prior, entry);
        prior = offset;
        entry = {0, item->IpAddress, item->IpMask, item->Context};
        link = &entry.next;
    }
    if (link == &entry.next) result.put(prior, entry);
    return node;
}

U32 get_adapters_info(Process& p) {
    const auto address = p.argument(0), size_address = p.argument(1);
    if (!size_address) return ERROR_INVALID_PARAMETER;
    p.memory.check(size_address, sizeof(U32), Memory::Read | Memory::Write);
    const auto capacity = p.memory.load(size_address, 32);
    std::vector<std::uint8_t> buffer;
    const auto status = collect_adapters<IP_ADAPTER_INFO>(::GetAdaptersInfo, buffer);
    if (status != ERROR_SUCCESS) return status;
    Snapshot result(address);
    std::vector<std::size_t> offsets;
    const auto* first = reinterpret_cast<const IP_ADAPTER_INFO*>(buffer.data());
    for (auto* item = first; item; item = item->Next) offsets.push_back(result.reserve<AdapterInfo32>());
    std::size_t index = 0;
    for (auto* item = first; item; item = item->Next, ++index) {
        AdapterInfo32 record{};
        record.next = item->Next ? result.pointer(offsets[index + 1]) : 0;
        record.combo_index = item->ComboIndex;
        std::memcpy(record.name, item->AdapterName, sizeof(record.name));
        std::memcpy(record.description, item->Description, sizeof(record.description));
        record.address_length = item->AddressLength;
        std::memcpy(record.address, item->Address, sizeof(record.address));
        record.index = item->Index;
        record.type = item->Type;
        record.dhcp_enabled = item->DhcpEnabled;
        // CurrentIpAddress is reserved. The embedded heads are always present.
        record.ip = ip_address(result, item->IpAddressList);
        record.gateway = ip_address(result, item->GatewayList);
        record.dhcp_server = ip_address(result, item->DhcpServer);
        record.have_wins = item->HaveWins;
        record.primary_wins = ip_address(result, item->PrimaryWinsServer);
        record.secondary_wins = ip_address(result, item->SecondaryWinsServer);
        record.lease_obtained = std::int32_t(item->LeaseObtained);
        record.lease_expires = std::int32_t(item->LeaseExpires);
        result.put(offsets[index], record);
    }
    return write_adapters(p, address, size_address, capacity, result);
}

SocketAddress32 socket_address(Snapshot& result, const SOCKET_ADDRESS& native) {
    const auto length = native.iSockaddrLength;
    if (!native.lpSockaddr || length <= 0) return {};
    return {result.append(native.lpSockaddr, std::size_t(length), alignof(U32)), length};
}

template<class Guest, class Native, class Fill>
U32 linked_list(Snapshot& result, const Native* current, const Fill& fill) {
    if (!current) return 0;
    const auto first = result.reserve<Guest>();
    auto offset = first;
    for (; current; current = current->Next) {
        Guest value{};
        fill(value, *current);
        const auto next = current->Next ? result.reserve<Guest>() : 0;
        value.next = current->Next ? result.pointer(next) : 0;
        result.put(offset, value);
        offset = next;
    }
    return result.pointer(first);
}

template<class Guest = AddressNode32, class Node>
U32 address_list(Snapshot& result, const Node* first) {
    return linked_list<Guest>(result, first, [&](Guest& value, const Node& node) {
        value.length = sizeof(Guest);
        // Flags and Reserved occupy the same second DWORD on these native forms.
        std::memcpy(&value.flags, reinterpret_cast<const std::uint8_t*>(&node) + sizeof(U32), sizeof(U32));
        value.socket = socket_address(result, node.Address);
        if constexpr (std::is_same_v<Guest, Prefix32>) {
            value.prefix_length = node.PrefixLength;
        } else if constexpr (std::is_same_v<Guest, Unicast32>) {
            value.prefix_origin = node.PrefixOrigin;
            value.suffix_origin = node.SuffixOrigin;
            value.dad_state = node.DadState;
            value.valid_lifetime = node.ValidLifetime;
            value.preferred_lifetime = node.PreferredLifetime;
            value.lease_lifetime = node.LeaseLifetime;
            value.prefix_length = node.OnLinkPrefixLength;
        }
    });
}

U32 get_adapters_addresses(Process& p) {
    const auto address = p.argument(3), size_address = p.argument(4);
    if (!size_address || p.argument(2)) return ERROR_INVALID_PARAMETER;
    p.memory.check(size_address, sizeof(U32), Memory::Read | Memory::Write);
    const auto capacity = p.memory.load(size_address, 32);
    const auto family = p.argument(0), flags = p.argument(1);
    std::vector<std::uint8_t> buffer;
    const auto status = collect_adapters<IP_ADAPTER_ADDRESSES>([&](auto* output, auto* size) {
        return ::GetAdaptersAddresses(family, flags, nullptr, output, size);
    }, buffer);
    if (status != ERROR_SUCCESS) return status;
    Snapshot result(address);
    const auto* first = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
    linked_list<AdapterAddresses32>(result, first, [&](AdapterAddresses32& value, const auto& adapter) {
        value.length = sizeof(value);
        value.index = adapter.IfIndex;
        value.name = result.text(adapter.AdapterName);
        value.unicast = address_list<Unicast32>(result, adapter.FirstUnicastAddress);
        value.anycast = address_list(result, adapter.FirstAnycastAddress);
        value.multicast = address_list(result, adapter.FirstMulticastAddress);
        value.dns_servers = address_list(result, adapter.FirstDnsServerAddress);
        value.dns_suffix = result.text(adapter.DnsSuffix);
        value.description = result.text(adapter.Description);
        value.friendly_name = result.text(adapter.FriendlyName);
        std::memcpy(value.physical_address, adapter.PhysicalAddress, sizeof(value.physical_address));
        value.physical_address_length = adapter.PhysicalAddressLength;
        value.flags = adapter.Flags;
        value.mtu = adapter.Mtu;
        value.type = adapter.IfType;
        value.oper_status = adapter.OperStatus;
        value.ipv6_index = adapter.Ipv6IfIndex;
        std::memcpy(value.zone_indices, adapter.ZoneIndices, sizeof(value.zone_indices));
        value.prefix = address_list<Prefix32>(result, adapter.FirstPrefix);
        value.transmit_speed = adapter.TransmitLinkSpeed;
        value.receive_speed = adapter.ReceiveLinkSpeed;
        value.wins_servers = address_list(result, adapter.FirstWinsServerAddress);
        value.gateways = address_list(result, adapter.FirstGatewayAddress);
        value.ipv4_metric = adapter.Ipv4Metric;
        value.ipv6_metric = adapter.Ipv6Metric;
        value.luid = adapter.Luid.Value;
        value.dhcp_v4 = socket_address(result, adapter.Dhcpv4Server);
        value.compartment = adapter.CompartmentId;
        value.network_guid = adapter.NetworkGuid;
        value.connection_type = adapter.ConnectionType;
        value.tunnel_type = adapter.TunnelType;
        value.dhcp_v6 = socket_address(result, adapter.Dhcpv6Server);
        std::memcpy(value.dhcp_v6_duid, adapter.Dhcpv6ClientDuid, sizeof(value.dhcp_v6_duid));
        value.dhcp_v6_duid_length = adapter.Dhcpv6ClientDuidLength;
        value.dhcp_v6_iaid = adapter.Dhcpv6Iaid;
        value.dns_suffixes = linked_list<DnsSuffix32>(result, adapter.FirstDnsSuffix,
            [](DnsSuffix32& suffix, const IP_ADAPTER_DNS_SUFFIX& native) {
                std::memcpy(suffix.value, native.String, sizeof(suffix.value));
            });
    });
    return write_adapters(p, address, size_address, capacity, result);
}

class Icmp {
public:
    explicit Icmp(Process& p) : p(p) {}
    ~Icmp() {
        for (const auto& [_, handle] : handles) ::IcmpCloseHandle(handle);
    }

    void install(const std::shared_ptr<Icmp>& self) {
        p.register_api("iphlpapi.dll", "IcmpCreateFile", 0, [self](Process&) { return self->create(); });
        p.register_api("iphlpapi.dll", "IcmpCloseHandle", 1, [self](Process&) { return self->close(); });
        p.register_api("iphlpapi.dll", "IcmpSendEcho2", 11, [self](Process&) { return self->send_echo(); });
    }

private:
    Process& p;
    std::map<U32, HANDLE> handles;
    U32 fail(U32 error) { p.set_error(error); return 0; }

    U32 create() {
        const auto handle = ::IcmpCreateFile();
        if (handle == INVALID_HANDLE_VALUE) {
            p.set_error(::GetLastError());
            return UINT32_MAX;
        }
        const auto token = p.state().next_handle++;
        try { handles.emplace(token, handle); }
        catch (...) { ::IcmpCloseHandle(handle); throw; }
        return token;
    }

    U32 close() {
        const auto iterator = handles.find(p.argument(0));
        if (iterator == handles.end()) return fail(ERROR_INVALID_HANDLE);
        if (!::IcmpCloseHandle(iterator->second)) return fail(::GetLastError());
        handles.erase(iterator);
        return TRUE;
    }

    U32 send_echo() {
        const auto handle = handles.find(p.argument(0));
        if (handle == handles.end()) return fail(ERROR_INVALID_HANDLE);
        if (p.argument(1) || p.argument(2)) return fail(ERROR_NOT_SUPPORTED);
        const auto request_address = p.argument(5), options_address = p.argument(7);
        const auto request_size = static_cast<WORD>(p.argument(6));
        const auto reply_address = p.argument(8), capacity = p.argument(9);
        if (!reply_address || (request_size && !request_address)) return fail(ERROR_INVALID_PARAMETER);
        if (capacity < sizeof(IcmpReply32) + request_size + 8) return fail(IP_BUF_TOO_SMALL);
        if (capacity > buffer_limit) return fail(ERROR_NOT_ENOUGH_MEMORY);
        p.memory.check(reply_address, capacity, Memory::Write);
        std::vector<std::uint8_t> request(request_size);
        if (request_size) p.memory.copy_out(request_address, request);
        IP_OPTION_INFORMATION options{};
        std::vector<std::uint8_t> option_data;
        if (options_address) {
            IcmpOptions32 guest{};
            p.memory.copy_out(options_address, {reinterpret_cast<std::uint8_t*>(&guest), sizeof(guest)});
            options.Ttl = guest.ttl;
            options.Tos = guest.tos;
            options.Flags = guest.flags;
            options.OptionsSize = guest.size;
            if (guest.size) {
                if (!guest.data) return fail(ERROR_INVALID_PARAMETER);
                option_data.resize(guest.size);
                p.memory.copy_out(guest.data, option_data);
                options.OptionsData = option_data.data();
            }
        }

        // The x64 API writes native reply headers. Allow for their extra bytes
        // before compacting the headers and rebasing response pointers.
        std::vector<std::uint8_t> native(capacity +
            (capacity / sizeof(IcmpReply32)) * (sizeof(ICMP_ECHO_REPLY) - sizeof(IcmpReply32)));
        const auto count = ::IcmpSendEcho2(handle->second, nullptr, nullptr, nullptr, p.argument(4),
            request.data(), request_size, options_address ? &options : nullptr, native.data(),
            DWORD(native.size()), std::min(p.argument(10), p.options.wait_budget_ms));
        if (!count) return fail(::GetLastError());
        if (count > capacity / sizeof(IcmpReply32)) return fail(IP_BUF_TOO_SMALL);
        Snapshot result(reply_address);
        for (DWORD i = 0; i < count; ++i) result.reserve<IcmpReply32>();
        const auto* replies = reinterpret_cast<const ICMP_ECHO_REPLY*>(native.data());
        for (DWORD i = 0; i < count; ++i) {
            const auto& reply = replies[i];
            IcmpReply32 guest{reply.Address, reply.Status, reply.RoundTripTime,
                reply.DataSize, reply.Reserved, result.append(reply.Data, reply.DataSize),
                {reply.Options.Ttl, reply.Options.Tos, reply.Options.Flags, reply.Options.OptionsSize,
                 result.append(reply.Options.OptionsData, reply.Options.OptionsSize)}};
            result.put(i * sizeof(IcmpReply32), guest);
        }
        if (result.bytes.size() > capacity) return fail(IP_BUF_TOO_SMALL);
        p.memory.copy_in(reply_address, result.bytes);
        return count;
    }
};
}

void install_iphelper(Process& p) {
    p.register_api("iphlpapi.dll", "GetAdaptersInfo", 2, get_adapters_info);
    p.register_api("iphlpapi.dll", "GetAdaptersAddresses", 5, get_adapters_addresses);
    const auto icmp = std::make_shared<Icmp>(p);
    icmp->install(icmp);
}
}
#else
namespace wr {
void install_iphelper(Process&) {}
}
#endif
