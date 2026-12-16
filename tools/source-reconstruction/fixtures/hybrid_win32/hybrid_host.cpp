#include "hybrid_abi.h"
#include "packet.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
extern "C" Packet32* __cdecl original_run(Packet32* packet, w2w_word input);

namespace {
struct Observer {
    unsigned calls = 0;
    w2w_word checksum = 0;
    bool reject = false;
    int callback_errno = 0;
};

w2w_word __stdcall observe(void* user, w2w_word checksum) {
    auto& observer = *static_cast<Observer*>(user);
    ++observer.calls;
    observer.checksum = checksum;
    observer.callback_errno = errno;
    errno = EILSEQ;
    return observer.reject ? 1 : 0;
}

w2w_word call_recovered(w2w_context* context, w2w_word input, unsigned char* output, w2w_word output_size) {
    w2w_word result, esp_before, esp_after, ebp_before, ebp_after, ebx_after, esi_after, edi_after;
    __asm {
        mov esp_before, esp
        mov ebp_before, ebp
        mov ebx, 12345678h
        mov esi, 23456789h
        mov edi, 3456789ah
        push output_size
        push output
        push input
        push context
        call w2w_run
        mov result, eax
        mov esp_after, esp
        mov ebp_after, ebp
        mov ebx_after, ebx
        mov esi_after, esi
        mov edi_after, edi
    }
    if (esp_before != esp_after || ebp_before != ebp_after || ebx_after != 0x12345678 ||
        esi_after != 0x23456789 || edi_after != 0x3456789a)
        return W2W_ABI_ERROR;
    return result;
}
}

int main() {
    Observer observer;
    auto* context = w2w_create(observe, &observer);
    if (!context || w2w_create(nullptr, &observer) || w2w_live_contexts() != 1) return 1;

    auto* output = new unsigned char[sizeof(Packet32) + 1];
    std::memset(output, 0xa5, sizeof(Packet32) + 1);
    unsigned char untouched[sizeof(Packet32) + 1];
    std::memcpy(untouched, output, sizeof(untouched));

    errno = EDOM;
    if (call_recovered(context, 0, output, sizeof(Packet32) - 1) != W2W_BAD_ARGUMENT ||
        observer.calls != 0 || errno != EDOM || w2w_active_work(context) != 0 ||
        std::memcmp(output, untouched, sizeof(untouched)) != 0) return 2;

    constexpr w2w_word argument = 0x12345678;
    Packet32 expected{};
    if (original_run(&expected, argument) != &expected) return 3;
    const auto accepted = call_recovered(context, argument, output, sizeof(Packet32) + 1);
    if (observer.calls == 1 && observer.callback_errno == ERANGE && errno == EILSEQ) return 8;
    if (accepted != W2W_OK ||
        observer.calls != 1 || observer.checksum != expected.checksum || observer.callback_errno != EDOM ||
        errno != EILSEQ || w2w_active_work(context) != 0 ||
        std::memcmp(output, &expected, sizeof(expected)) != 0 || output[sizeof(Packet32)] != 0xa5) return 3;

    std::memcpy(output, untouched, sizeof(untouched));
    observer.reject = true;
    errno = EDOM;
    if (call_recovered(context, argument, output, sizeof(Packet32)) != W2W_REJECTED ||
        observer.calls != 2 || observer.callback_errno != EDOM || errno != EILSEQ || w2w_active_work(context) != 0 ||
        std::memcmp(output, untouched, sizeof(untouched)) != 0) return 4;

    errno = EDOM;
    if (call_recovered(context, 0xffffffffu, output, sizeof(Packet32)) != W2W_FAILED ||
        observer.calls != 2 || errno != EDOM || w2w_active_work(context) != 0 ||
        std::memcmp(output, untouched, sizeof(untouched)) != 0) return 5;

    observer.reject = false;
    errno = EDOM;
    if (call_recovered(context, argument, output, sizeof(Packet32)) != W2W_OK ||
        observer.calls != 3 || observer.callback_errno != EDOM || w2w_active_work(context) != 0 ||
        std::memcmp(output, &expected, sizeof(expected)) != 0) return 6;

    delete[] output;
    w2w_destroy(context);
    if (observer.calls != 3 || w2w_live_contexts() != 0) return 7;
    std::puts("{\"stack_and_nonvolatile_preserved_in_both_directions\":true,"
              "\"crt_errno_isolated\":true,\"allocation_ownership_preserved\":true,"
              "\"callback_lifetime_verified\":true,\"failure_cleanup_verified\":true}");
}
