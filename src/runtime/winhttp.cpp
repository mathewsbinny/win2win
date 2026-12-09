#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <utility>

namespace wr {
namespace {
enum class HandleKind { session, connection, request };

struct StatusNotification {
    HINTERNET handle{};
    HINTERNET info_handle{};
    U32 context{}, status{}, length{};
    std::size_t callback_slot{};
    std::vector<std::uint8_t> data;
};

struct CallbackCapture;
std::mutex capture_mutex;
std::map<HINTERNET, CallbackCapture*> active_captures;
thread_local CallbackCapture* calling_capture{};

struct CallbackCapture {
    std::vector<HINTERNET> captured;
    CallbackCapture* previous{};
    std::vector<StatusNotification> events;
    bool overflow{};

    explicit CallbackCapture(HINTERNET handle, bool enabled,
                             std::span<const HINTERNET> related = {}) {
        if (!enabled) return;
        captured.reserve(related.size() + 1);
        const std::lock_guard lock(capture_mutex);
        const auto add = [&](HINTERNET native) {
            if (!active_captures.emplace(native, this).second)
                throw std::logic_error("concurrent native calls on one WinHTTP handle");
            captured.push_back(native);
        };
        try {
            add(handle);
            for (const auto native : related) add(native);
        } catch (...) {
            for (const auto native : captured) active_captures.erase(native);
            throw;
        }
        previous = calling_capture;
        calling_capture = this;
    }

    void stop() {
        if (captured.empty()) return;
        const std::lock_guard lock(capture_mutex);
        for (const auto native : captured) active_captures.erase(native);
        calling_capture = previous;
        captured.clear();
    }

    ~CallbackCapture() { stop(); }
    CallbackCapture(const CallbackCapture&) = delete;
    CallbackCapture& operator=(const CallbackCapture&) = delete;
};

bool status_text(DWORD status) {
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_RESOLVING_NAME:
    case WINHTTP_CALLBACK_STATUS_NAME_RESOLVED:
    case WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER:
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER:
    case WINHTTP_CALLBACK_STATUS_REDIRECT:
        return true;
    default:
        return false;
    }
}

bool status_dword(DWORD status) {
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_REQUEST_SENT:
    case WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED:
    case WINHTTP_CALLBACK_STATUS_INTERMEDIATE_RESPONSE:
    case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE:
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
    case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
        return true;
    default:
        return false;
    }
}

void native_status(std::size_t callback_slot, HINTERNET handle, DWORD_PTR context,
                   DWORD status, LPVOID information, DWORD length) noexcept {
    const std::lock_guard lock(capture_mutex);
    const auto found = active_captures.find(handle);
    // A created handle is new to the registry during its native callback.
    auto* capture = found == active_captures.end() ? calling_capture : found->second;
    if (!capture || capture->overflow) return;
    try {
        if (capture->events.size() >= 128 || length > 32768 || context > UINT32_MAX)
            throw std::length_error("WinHTTP callback buffer limit");
        StatusNotification event{handle, nullptr, U32(context), status, length, callback_slot, {}};
        if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CREATED ||
            status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
            if (!information || length != sizeof(HINTERNET))
                throw std::runtime_error("unexpected WinHTTP handle callback payload");
            std::memcpy(&event.info_handle, information, sizeof(HINTERNET));
            event.length = sizeof(U32);
        } else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
            if (!information || length != sizeof(WINHTTP_ASYNC_RESULT))
                throw std::runtime_error("unexpected WinHTTP failure callback payload");
            WINHTTP_ASYNC_RESULT error;
            std::memcpy(&error, information, sizeof(error));
            if (error.dwResult > UINT32_MAX)
                throw std::runtime_error("WinHTTP operation does not fit PE32");
            const std::array<U32, 2> fields{U32(error.dwResult), error.dwError};
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(fields.data());
            event.data.assign(bytes, bytes + sizeof(fields));
            event.length = sizeof(fields);
        } else if (length) {
            const bool text = status_text(status);
            if (!information || (text ? length % 2 : !status_dword(status) || length != sizeof(DWORD)))
                throw std::runtime_error("unsupported WinHTTP callback payload layout");
            const auto* bytes = static_cast<const std::uint8_t*>(information);
            event.data.assign(bytes, bytes + length);
            // Some native length fields exclude the trailing UTF-16 NUL.
            if (text) event.data.resize(event.data.size() + sizeof(char16_t), 0);
        }
        capture->events.push_back(std::move(event));
    } catch (...) {
        capture->overflow = true;
    }
}

// WinHTTP tracks callback identity when callbacks are inherited and later
// replaced. One shared native pointer conflates distinct guest registrations.
template<std::size_t Slot>
void CALLBACK native_trampoline(HINTERNET handle, DWORD_PTR context, DWORD status,
                                LPVOID information, DWORD length) noexcept {
    native_status(Slot, handle, context, status, information, length);
}

template<std::size_t... Slots>
constexpr auto make_trampolines(std::index_sequence<Slots...>) {
    return std::array<WINHTTP_STATUS_CALLBACK, sizeof...(Slots)>{&native_trampoline<Slots>...};
}

constexpr auto native_trampolines = make_trampolines(std::make_index_sequence<64>{});

struct InternetHandle {
    HINTERNET native;
    HandleKind kind;
    U32 callback{}, notification_flags{};
    bool closing_notified{};
    // Native WinHTTP can reuse the optional POST buffer during redirects or authentication.
    std::vector<std::uint8_t> request_data;

    InternetHandle(HINTERNET native, HandleKind kind) : native(native), kind(kind) {}
    ~InternetHandle() { if (native) ::WinHttpCloseHandle(native); }
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
};

class WinHttp {
public:
    explicit WinHttp(Process& process) : p(process) {}
    void install(const std::shared_ptr<WinHttp>& self);

private:
    Process& p;
    std::map<U32, std::unique_ptr<InternetHandle>> handles;
    std::map<HINTERNET, U32> awaiting_close_status;
    std::array<U32, native_trampolines.size()> callback_addresses{};

    U32 arg(unsigned index) { return p.argument(index); }
    U32 fail(DWORD error) { p.set_error(error); return FALSE; }
    U32 add(HINTERNET native, HandleKind kind, U32 callback = 0, U32 flags = 0);
    U32 token_for(HINTERNET native) const;
    void dispatch(CallbackCapture& capture);
    U32 set_status_callback();
    InternetHandle* find(U32 token, HandleKind kind);
    U32 open();
    U32 connect();
    U32 open_request();
    U32 send_request();
    U32 receive_response();
    U32 query_headers();
    U32 query_available();
    U32 read_data();
    U32 close();
};

std::wstring guest_string(Process& p, U32 address) {
    if (!address) return {};
    const auto wide = p.read_wstring(address);
    return {wide.begin(), wide.end()};
}

LPCWSTR optional_string(U32 address, const std::wstring& value) {
    return address ? value.c_str() : nullptr;
}

U32 WinHttp::add(HINTERNET native, HandleKind kind, U32 callback, U32 flags) {
    if (!native) return fail(::GetLastError());
    InternetHandle owner(native, kind);
    auto handle = std::make_unique<InternetHandle>(native, kind);
    owner.native = nullptr;
    handle->callback = callback;
    handle->notification_flags = flags;
    const U32 token = p.state().next_handle++;
    awaiting_close_status.erase(native);
    handles.emplace(token, std::move(handle));
    return token;
}

U32 WinHttp::token_for(HINTERNET native) const {
    const auto found = std::find_if(handles.begin(), handles.end(), [native](const auto& entry) {
        return entry.second->native == native;
    });
    return found == handles.end() ? 0 : found->first;
}

void WinHttp::dispatch(CallbackCapture& capture) {
    capture.stop();
    if (capture.overflow)
        throw GuestFault(FaultKind::unsupported, p.cpu.eip, "unsupported WinHTTP callback payload or queue limit");
    for (const auto& event : capture.events) {
        if (p.exited()) break;
        const auto closing = event.status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING;
        auto token = token_for(event.handle);
        if (closing) {
            if (token) handles.at(token)->closing_notified = true;
            else if (const auto retired = awaiting_close_status.find(event.handle);
                     retired != awaiting_close_status.end()) {
                token = retired->second;
                awaiting_close_status.erase(retired);
            }
        }
        if (!token) continue;
        const auto callback = callback_addresses[event.callback_slot];
        if (!callback) continue;
        const auto info_token = event.info_handle == event.handle ? token
            : event.info_handle ? token_for(event.info_handle) : 0;
        if (event.info_handle && !info_token) continue;
        const auto payload_size = info_token ? sizeof(U32) : event.data.size();
        const U32 address = payload_size ? p.allocate_bytes(payload_size) : 0;
        try {
            if (info_token) p.memory.store(address, info_token, 32);
            else if (address) p.memory.copy_in(address, event.data);
            const std::array<U32, 5> arguments{token, event.context, event.status, address, event.length};
            (void)p.callback(callback, arguments);
        } catch (...) {
            if (address) p.memory.release(address);
            throw;
        }
        if (address) p.memory.release(address);
    }
}

U32 WinHttp::set_status_callback() {
    const auto found = handles.find(arg(0));
    if (found == handles.end()) {
        p.set_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        return UINT32_MAX;
    }
    if (arg(3)) {
        p.set_error(ERROR_INVALID_PARAMETER);
        return UINT32_MAX;
    }
    auto& handle = *found->second;
    const U32 replacement = arg(1);
    WINHTTP_STATUS_CALLBACK trampoline{};
    auto slot = callback_addresses.end();
    if (replacement) {
        p.memory.check(replacement, 1, Memory::Execute);
        slot = std::find(callback_addresses.begin(), callback_addresses.end(), replacement);
        if (slot == callback_addresses.end())
            slot = std::find(callback_addresses.begin(), callback_addresses.end(), 0u);
        if (slot == callback_addresses.end()) {
            p.set_error(ERROR_NOT_ENOUGH_MEMORY);
            return UINT32_MAX;
        }
        trampoline = native_trampolines[slot - callback_addresses.begin()];
    }
    if (::WinHttpSetStatusCallback(handle.native, trampoline, arg(2), 0) ==
        WINHTTP_INVALID_STATUS_CALLBACK) {
        p.set_error(::GetLastError());
        return UINT32_MAX;
    }
    if (slot != callback_addresses.end()) *slot = replacement;
    handle.notification_flags = replacement ? arg(2) : 0;
    return std::exchange(handle.callback, replacement);
}

InternetHandle* WinHttp::find(U32 token, HandleKind kind) {
    const auto found = handles.find(token);
    if (found == handles.end()) {
        fail(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (found->second->kind != kind) {
        fail(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        return nullptr;
    }
    return found->second.get();
}

U32 WinHttp::open() {
    const U32 flags = arg(4);
    // WINHTTP_FLAG_SECURE_DEFAULTS also enables asynchronous operation.
    if (flags & (WINHTTP_FLAG_ASYNC | WINHTTP_FLAG_SECURE_DEFAULTS))
        return fail(ERROR_NOT_SUPPORTED);
    const auto agent = guest_string(p, arg(0));
    const auto proxy = guest_string(p, arg(2));
    const auto bypass = guest_string(p, arg(3));
    return add(::WinHttpOpen(optional_string(arg(0), agent), arg(1),
                             optional_string(arg(2), proxy), optional_string(arg(3), bypass),
                             flags), HandleKind::session);
}

U32 WinHttp::connect() {
    const auto session = find(arg(0), HandleKind::session);
    if (!session) return FALSE;
    const auto server = guest_string(p, arg(1));
    CallbackCapture capture(session->native, session->callback != 0);
    const U32 token = add(::WinHttpConnect(session->native, optional_string(arg(1), server),
                                          static_cast<INTERNET_PORT>(arg(2)), arg(3)),
                          HandleKind::connection, session->callback, session->notification_flags);
    dispatch(capture);
    return token;
}

U32 WinHttp::open_request() {
    const auto connection = find(arg(0), HandleKind::connection);
    if (!connection) return FALSE;
    const auto verb = guest_string(p, arg(1));
    const auto object = guest_string(p, arg(2));
    const auto version = guest_string(p, arg(3));
    const auto referer = guest_string(p, arg(4));

    std::vector<std::wstring> types;
    std::vector<LPCWSTR> type_pointers;
    const U32 accept = arg(5);
    if (accept) {
        for (std::uint64_t slot = accept; ; slot += sizeof(U32)) {
            if (slot > UINT32_MAX) return fail(ERROR_INVALID_PARAMETER);
            const U32 value = p.memory.load(U32(slot), 32);
            if (!value) break;
            types.push_back(guest_string(p, value));
        }
        for (const auto& type : types) type_pointers.push_back(type.c_str());
        type_pointers.push_back(nullptr);
    }
    CallbackCapture capture(connection->native, connection->callback != 0);
    const U32 token = add(::WinHttpOpenRequest(connection->native, optional_string(arg(1), verb),
                                              optional_string(arg(2), object), optional_string(arg(3), version),
                                              optional_string(arg(4), referer),
                                              accept ? type_pointers.data() : nullptr, arg(6)),
                          HandleKind::request, connection->callback, connection->notification_flags);
    dispatch(capture);
    return token;
}

U32 WinHttp::send_request() {
    auto request = find(arg(0), HandleKind::request);
    if (!request) return FALSE;
    const U32 header_address = arg(1);
    const U32 header_length = arg(2);
    std::wstring headers;
    if (header_address && header_length == UINT32_MAX) {
        headers = guest_string(p, header_address);
    } else if (header_address && header_length) {
        const auto size = std::size_t(header_length) * sizeof(wchar_t);
        p.memory.check(header_address, size, Memory::Read);
        headers.resize(header_length);
        p.memory.copy_out(header_address,
                          {reinterpret_cast<std::uint8_t*>(headers.data()), size});
    }

    const U32 data_address = arg(3);
    const U32 data_length = arg(4);
    std::vector<std::uint8_t> body;
    if (data_address && data_length) {
        p.memory.check(data_address, data_length, Memory::Read);
        body.resize(data_length);
        p.memory.copy_out(data_address, body);
    }
    if (const char* v = std::getenv("WIN2WIN_OFFLINE"); v && v[0] && v[0] != '0')
        return fail(ERROR_WINHTTP_CANNOT_CONNECT);
    CallbackCapture capture(request->native, request->callback != 0);
    const BOOL ok = ::WinHttpSendRequest(request->native, optional_string(header_address, headers),
                                         header_length, body.empty() ? nullptr : body.data(),
                                         data_length, arg(5), static_cast<DWORD_PTR>(arg(6)));
    const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
    if (ok) request->request_data = std::move(body);
    dispatch(capture);
    return ok ? TRUE : fail(error);
}

U32 WinHttp::receive_response() {
    auto request = find(arg(0), HandleKind::request);
    if (!request) return FALSE;
    if (arg(1)) return fail(ERROR_INVALID_PARAMETER);
    CallbackCapture capture(request->native, request->callback != 0);
    const BOOL ok = ::WinHttpReceiveResponse(request->native, nullptr);
    const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
    if (ok) request->request_data.clear();
    dispatch(capture);
    return ok ? TRUE : fail(error);
}

U32 WinHttp::query_headers() {
    const auto request = find(arg(0), HandleKind::request);
    if (!request) return FALSE;
    const U32 info = arg(1);
    const auto name = guest_string(p, arg(2));
    const U32 buffer = arg(3), length = arg(4), index = arg(5);
    if (!length) return fail(ERROR_INVALID_PARAMETER);
    p.memory.check(length, sizeof(U32), Memory::Write);
    DWORD size = p.memory.load(length, 32);
    DWORD position = 0;
    if (index) {
        p.memory.check(index, sizeof(U32), Memory::Write);
        position = p.memory.load(index, 32);
    }
    std::vector<std::uint8_t> output;
    if (buffer) {
        if (size) p.memory.check(buffer, size, Memory::Write);
        output.resize(size ? size : 1);
    }
    const BOOL ok = ::WinHttpQueryHeaders(request->native, info, optional_string(arg(2), name),
                                         buffer ? output.data() : nullptr, &size,
                                         index ? &position : nullptr);
    if (!ok) {
        const DWORD error = ::GetLastError();
        if (error == ERROR_INSUFFICIENT_BUFFER) p.memory.store(length, size, 32);
        return fail(error);
    }
    const auto bytes = std::size_t(size) +
        ((info & (WINHTTP_QUERY_FLAG_NUMBER | WINHTTP_QUERY_FLAG_NUMBER64 | WINHTTP_QUERY_FLAG_SYSTEMTIME)) ? 0 : sizeof(wchar_t));
    if (buffer && bytes <= output.size())
        p.memory.copy_in(buffer, {output.data(), bytes});
    p.memory.store(length, size, 32);
    if (index) p.memory.store(index, position, 32);
    return TRUE;
}

U32 WinHttp::query_available() {
    const auto request = find(arg(0), HandleKind::request);
    if (!request) return FALSE;
    const U32 output = arg(1);
    if (!output) return fail(ERROR_INVALID_PARAMETER);
    p.memory.check(output, sizeof(U32), Memory::Write);
    DWORD available{};
    CallbackCapture capture(request->native, request->callback != 0);
    const BOOL ok = ::WinHttpQueryDataAvailable(request->native, &available);
    const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
    if (ok) p.memory.store(output, available, 32);
    dispatch(capture);
    return ok ? TRUE : fail(error);
}

U32 WinHttp::read_data() {
    const auto request = find(arg(0), HandleKind::request);
    if (!request) return FALSE;
    const U32 buffer = arg(1), capacity = arg(2), output = arg(3);
    if (!output || !buffer) return fail(ERROR_INVALID_PARAMETER);
    p.memory.check(output, sizeof(U32), Memory::Write);
    if (capacity) p.memory.check(buffer, capacity, Memory::Write);
    std::vector<std::uint8_t> data(capacity ? capacity : 1);
    DWORD read{};
    CallbackCapture capture(request->native, request->callback != 0);
    const BOOL ok = ::WinHttpReadData(request->native, data.data(), capacity, &read);
    const DWORD error = ok ? ERROR_SUCCESS : ::GetLastError();
    if (ok && read) p.memory.copy_in(buffer, {data.data(), read});
    p.memory.store(output, read, 32);
    dispatch(capture);
    return ok ? TRUE : fail(error);
}

U32 WinHttp::close() {
    const auto found = handles.find(arg(0));
    if (found == handles.end()) return fail(ERROR_INVALID_HANDLE);
    const U32 token = found->first;
    const auto native = found->second->native;
    const U32 callback = found->second->callback;
    // Closing an ancestor can notify every descendant. Bind their native
    // handles for this call too, including callbacks arriving on worker threads.
    std::vector<HINTERNET> related;
    for (const auto& entry : handles) {
        if (entry.first != token && entry.second->callback)
            related.push_back(entry.second->native);
    }
    for (const auto& entry : awaiting_close_status) related.push_back(entry.first);
    CallbackCapture capture(native, callback || !related.empty(), related);
    if (!::WinHttpCloseHandle(native)) return fail(::GetLastError());
    // WinHTTP can defer an ancestor's closing notification until a recorded
    // descendant is closed. Retain only its guest token, never a usable handle.
    if ((found->second->notification_flags & WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) &&
        !found->second->closing_notified)
        awaiting_close_status.emplace(native, token);
    found->second->native = nullptr;
    handles.erase(found);
    dispatch(capture);
    return TRUE;
}

void WinHttp::install(const std::shared_ptr<WinHttp>& self) {
    const auto add = [this, &self](const char* name, unsigned args, U32 (WinHttp::*method)()) {
        p.register_api("winhttp.dll", name, args, [self, method](Process&) {
            return ((*self).*method)();
        });
    };
    add("WinHttpOpen", 5, &WinHttp::open);
    add("WinHttpConnect", 4, &WinHttp::connect);
    add("WinHttpSetStatusCallback", 4, &WinHttp::set_status_callback);
    add("WinHttpOpenRequest", 7, &WinHttp::open_request);
    add("WinHttpSendRequest", 7, &WinHttp::send_request);
    add("WinHttpReceiveResponse", 2, &WinHttp::receive_response);
    add("WinHttpQueryHeaders", 6, &WinHttp::query_headers);
    add("WinHttpQueryDataAvailable", 2, &WinHttp::query_available);
    add("WinHttpReadData", 4, &WinHttp::read_data);
    add("WinHttpCloseHandle", 1, &WinHttp::close);
}
}
void install_winhttp(Process& p) {
    const auto backend = std::make_shared<WinHttp>(p);
    backend->install(backend);
}
}
#else
namespace wr {
void install_winhttp(Process&) {}
}
#endif
