#include "hybrid_abi.h"
#include "packet.hpp"

#include <cerrno>
#include <cstring>
#include <string>

static_assert(sizeof(Packet32) == W2W_PACKET_BYTES);

struct w2w_context {
    w2w_callback callback;
    void* user;
    std::string owned_text;
    w2w_word active_work;
};

namespace {
w2w_word live_contexts;

struct Work {
    explicit Work(w2w_context& owner) : owner(owner), local(owner.owned_text) {
        ++owner.active_work;
    }
    ~Work() { --owner.active_work; }

    w2w_context& owner;
    std::string local;
};

w2w_word notify(w2w_callback callback, void* user, w2w_word checksum) {
    w2w_word result, esp_before, esp_after, ebp_before, ebp_after, ebx_after, esi_after, edi_after;
    __asm {
        mov esp_before, esp
        mov ebp_before, ebp
        mov ebx, 12345678h
        mov esi, 23456789h
        mov edi, 3456789ah
        push checksum
        push user
        call callback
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
    return result ? W2W_REJECTED : W2W_OK;
}
}

w2w_context* __stdcall w2w_create(w2w_callback callback, void* user) {
    if (!callback) return nullptr;
    try {
        auto* context = new w2w_context{callback, user, std::string(256, 'x'), 0};
        ++live_contexts;
        return context;
    } catch (...) {
        return nullptr;
    }
}

void __stdcall w2w_destroy(w2w_context* context) {
    if (context) {
        delete context;
        --live_contexts;
    }
}

w2w_word __stdcall w2w_run(w2w_context* context, w2w_word input, unsigned char* output, w2w_word size) {
    if (!context || !output || size < sizeof(Packet32)) return W2W_BAD_ARGUMENT;
    try {
        Work work(*context);
        Packet32 packet{};
        packet.initialize(input);
        if (input == 0xffffffffu) throw W2W_FAILED;
        errno = ERANGE;
        const w2w_word status = notify(context->callback, context->user, packet.checksum);
        if (errno != ERANGE) return W2W_ABI_ERROR;
        if (status != W2W_OK) return status;
        std::memcpy(output, &packet, sizeof(packet));
        return W2W_OK;
    } catch (...) {
        return W2W_FAILED;
    }
}

w2w_word __stdcall w2w_active_work(const w2w_context* context) {
    return context->active_work;
}

w2w_word __stdcall w2w_live_contexts() {
    return live_contexts;
}
