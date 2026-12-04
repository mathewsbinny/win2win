
#define _USE_32BIT_TIME_T
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stddef.h>

static char buffer[65536];
static unsigned char request[] = {0xa0, 0, 0x16, 0xfe, 0xff, 0x42};
static union { LARGE_INTEGER alignment; unsigned char data[256]; } echo_buffer;

static int inside(const void* pointer, ULONG bytes, ULONG size) {
    const ULONG_PTR base = (ULONG_PTR)buffer;
    const ULONG_PTR address = (ULONG_PTR)pointer;
    return address >= base && address - base <= size && bytes <= size - (address - base);
}

static int ip_addresses(const IP_ADDR_STRING* entry, ULONG size) {
    unsigned count = 0;
    while (entry && count++ < 1024) {
        if (!inside(entry, sizeof(*entry), size)) return 0;
        if (entry->IpAddress.String[15] != 0 || entry->IpMask.String[15] != 0) return 0;
        entry = entry->Next;
    }
    return entry == 0;
}

static int adapters_info(void) {
    ULONG required = 0;
    const DWORD first = GetAdaptersInfo(0, &required);
    if (first == ERROR_NO_DATA) return 0;
    if (first != ERROR_BUFFER_OVERFLOW || !required || required >= sizeof(buffer)) return 10;

    ULONG bytes = 0;
    if (GetAdaptersInfo((IP_ADAPTER_INFO*)buffer, &bytes) != ERROR_BUFFER_OVERFLOW
        || bytes != required) return 11;
    bytes = required;
    if (GetAdaptersInfo((IP_ADAPTER_INFO*)buffer, &bytes) != ERROR_SUCCESS || bytes > required) return 12;

    const IP_ADAPTER_INFO* entry = (const IP_ADAPTER_INFO*)buffer;
    unsigned count = 0;
    while (entry && count++ < 1024) {
        if (!inside(entry, sizeof(*entry), bytes) || !entry->AdapterName[0]
            || entry->AddressLength > MAX_ADAPTER_ADDRESS_LENGTH
            || !ip_addresses(&entry->IpAddressList, bytes)
            || !ip_addresses(&entry->GatewayList, bytes)
            || !ip_addresses(&entry->DhcpServer, bytes)
            || !ip_addresses(&entry->PrimaryWinsServer, bytes)
            || !ip_addresses(&entry->SecondaryWinsServer, bytes)) return 13;
        entry = entry->Next;
    }
    return entry ? 14 : 0;
}

static int socket_address(SOCKET_ADDRESS address, ULONG size) {
    if (!address.lpSockaddr) return address.iSockaddrLength == 0;
    if (!inside(address.lpSockaddr, sizeof(ADDRESS_FAMILY), size) ||
        address.iSockaddrLength < (int)sizeof(ADDRESS_FAMILY)) return 0;
    if (!inside(address.lpSockaddr, address.iSockaddrLength, size)) return 0;
    return address.lpSockaddr->sa_family == AF_INET || address.lpSockaddr->sa_family == AF_INET6;
}

static int adapters_addresses(void) {
    const ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_WINS_INFO | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG required = 0;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, 0, 0, &required) != ERROR_BUFFER_OVERFLOW
        || !required || required >= sizeof(buffer)) return 20;
    ULONG bytes = 4;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, 0, (IP_ADAPTER_ADDRESSES*)buffer, &bytes) != ERROR_BUFFER_OVERFLOW
        || bytes != required) return 21;
    bytes = required;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, 0, (IP_ADAPTER_ADDRESSES*)buffer, &bytes) != NO_ERROR
        || bytes > required) return 22;

    const IP_ADAPTER_ADDRESSES* entry = (const IP_ADAPTER_ADDRESSES*)buffer;
    unsigned count = 0, addresses = 0;
    while (entry && count++ < 1024) {
        if (!inside(entry, sizeof(*entry), bytes) || entry->Length != sizeof(*entry)
            || !inside(entry->AdapterName, 1, bytes) || !entry->AdapterName[0]
            || !inside(entry->FriendlyName, sizeof(wchar_t), bytes)
            || !inside(entry->Description, sizeof(wchar_t), bytes)
            || entry->PhysicalAddressLength > MAX_ADAPTER_ADDRESS_LENGTH) return 23;
        const IP_ADAPTER_UNICAST_ADDRESS* current = entry->FirstUnicastAddress;
        unsigned entries = 0;
        while (current && entries++ < 1024) {
            if (!inside(current, sizeof(*current), bytes) || current->Length != sizeof(*current)
                || !socket_address(current->Address, bytes)) return 24;
            current = current->Next;
        }
        if (current) return 25;
        addresses += entries;

        const IP_ADAPTER_PREFIX* prefix = entry->FirstPrefix;
        entries = 0;
        while (prefix && entries++ < 1024) {
            if (!inside(prefix, sizeof(*prefix), bytes) || prefix->Length != sizeof(*prefix)
                || !socket_address(prefix->Address, bytes) || prefix->PrefixLength > 128) return 26;
            prefix = prefix->Next;
        }
        if (prefix) return 27;
        entry = entry->Next;
    }
    if (entry || !addresses) return 28;
    return 0;
}

static int echo(void) {
    HANDLE handle = IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE) return 30;
    IP_OPTION_INFORMATION options = {64, 0, 0, 0, 0};
    if (IcmpSendEcho2(handle, 0, 0, 0, 0x0100007f,
        request, sizeof(request), &options, echo_buffer.data, 8, 1000)) return 31;
    if (IcmpSendEcho2(handle, 0, 0, 0, 0x0100007f,
        request, sizeof(request), &options, echo_buffer.data, sizeof(echo_buffer.data), 1000) != 1) return 32;
    const ICMP_ECHO_REPLY* response = (const ICMP_ECHO_REPLY*)echo_buffer.data;
    const ULONG_PTR data = (ULONG_PTR)response->Data;
    const ULONG_PTR base = (ULONG_PTR)echo_buffer.data;
    if (response->Address != 0x0100007f || response->Status || response->DataSize != sizeof(request)
        || data < base + sizeof(*response) || data + sizeof(request) > base + sizeof(echo_buffer.data)) return 33;
    for (unsigned i = 0; i < sizeof(request); ++i)
        if (((const unsigned char*)response->Data)[i] != request[i]) return 34;
    if (!IcmpCloseHandle(handle)) return 35;
    if (IcmpCloseHandle(INVALID_HANDLE_VALUE)) return 36;
    return 0;
}

void probe(void) {
    int result = adapters_info();
    if (!result) result = adapters_addresses();
    if (!result) result = echo();
    ExitProcess(result);
}
