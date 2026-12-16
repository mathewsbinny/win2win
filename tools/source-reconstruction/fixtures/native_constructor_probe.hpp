#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using ProbeObject = W2W_PROBE_OBJECT;
#undef W2W_PROBE_OBJECT

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const auto argument = std::strtoul(argv[1], nullptr, 16);
    const auto prefill = std::strtoul(argv[2], nullptr, 16);
    if (prefill > 255) return 2;
    ProbeObject storage;
    const auto object = &storage;
    std::memset(object, static_cast<int>(prefill), sizeof(storage));

    ProbeObject* result;
    std::uint32_t ebx_after, esi_after, edi_after, ebp_before, ebp_after, esp_before, esp_after;
    __asm {
        mov esp_before, esp
        mov ebp_before, ebp
        mov ebx, 12345678h
        mov esi, 23456789h
        mov edi, 3456789ah
        push argument
        mov ecx, object
        call ProbeObject::initialize
        mov result, eax
        mov esp_after, esp
        mov ebp_after, ebp
        mov ebx_after, ebx
        mov esi_after, esi
        mov edi_after, edi
    }
    const bool preserved = ebx_after == 0x12345678 && esi_after == 0x23456789 &&
                           edi_after == 0x3456789a && ebp_before == ebp_after;
    std::printf("{\"returns_self\":%s,\"stack_balanced\":%s,\"preserves_nonvolatile\":%s,\"object\":\"",
                result == object ? "true" : "false", esp_before == esp_after ? "true" : "false",
                preserved ? "true" : "false");
    const auto bytes = reinterpret_cast<const unsigned char*>(object);
    for (std::size_t index = 0; index < sizeof(storage); ++index)
        std::printf("%02x", static_cast<unsigned>(bytes[index]));
    std::puts("\"}");
}
