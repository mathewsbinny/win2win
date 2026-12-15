#include <windows.h>
#include <cstdint>
#include <cstdio>
#include "matching_context.hpp"
#include "matching_seh_outcome.hpp"

#pragma comment(lib, "kernel32.lib")

extern "C" std::uint32_t __fastcall fixture_constant();
extern "C" std::uint32_t __fastcall fixture_field(const void*);
extern "C" void __cdecl fixture_empty_plain();
extern "C" void __cdecl fixture_empty_zero();
extern "C" void __stdcall fixture_empty_pop(std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_store_argument(std::uint32_t, std::uint32_t, std::uint32_t*);
extern "C" std::uint32_t __fastcall fixture_store_field(void*, std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_store_adjusted(std::uint32_t, std::uint32_t, std::uint32_t*);
extern "C" std::uint8_t __fastcall fixture_byte_constant();
extern "C" std::uint8_t __stdcall fixture_byte_zero(std::uint32_t);
extern "C" std::uint8_t __fastcall fixture_byte_field(const void*);
extern "C" std::uint32_t __cdecl fixture_shift_stack(std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_shift_fields(const void*);
extern "C" std::uint32_t __fastcall fixture_field_address(const void*);
extern "C" std::uint32_t __stdcall fixture_stack_pointer(const void*, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_field_pointer(const void*);
extern "C" void __fastcall fixture_store_byte(void*);
extern "C" std::uint32_t __fastcall fixture_store_return_receiver(void*);
extern "C" std::uint32_t __stdcall fixture_store_immediate_stack(std::uint32_t, void*);
extern "C" std::uint32_t __fastcall fixture_atomic_increment(void*);
extern "C" std::uint32_t __fastcall fixture_boolean_field(void*);
extern "C" std::uint32_t __fastcall fixture_pointer_low_byte(const void*);
extern "C" std::uint32_t __stdcall fixture_pointer_signed_word(std::uint32_t, const void*);
extern "C" std::uint32_t __cdecl fixture_pointer_unsigned_word(const void*);
extern "C" std::uint32_t __fastcall fixture_publish_range(void*, std::uint32_t, const void*);
extern "C" std::uint32_t __fastcall fixture_indexed_dword(std::uintptr_t, std::uint32_t, std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_indexed_address(std::uintptr_t, std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_copy_overlapping(void*, std::uint32_t, std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __cdecl fixture_framed_zero();
extern "C" std::uint32_t __stdcall fixture_framed_load(void*);
extern "C" std::uint32_t __cdecl fixture_stack_sub(std::uint32_t, std::uint32_t);
extern "C" double __cdecl fixture_x87_one();
extern "C" std::uint32_t __stdcall fixture_branch_growth(std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_branch_signed_byte(const void*);
extern "C" std::uint32_t __fastcall fixture_guarded_load(const void*);
extern "C" std::uint32_t __cdecl fixture_repeated_fill(void*, std::uint32_t, const void*);
extern "C" void* __fastcall fixture_ordered_receiver_copy(const void*, std::uint32_t, void*);
extern "C" std::uint32_t __fastcall fixture_receiver_compare(const void*);

extern "C" __declspec(naked) void __fastcall fixture_store_relocated(void*) {
    __asm {
        mov dword ptr [ecx], offset fixture_constant
        _emit 0xc3
    }
}

namespace {
constexpr DWORD fixture_exception = 0xe12345abu;
volatile DWORD process_marker;
volatile DWORD* volatile process_pointer = &process_marker;
__declspec(thread) DWORD thread_marker = 0x20;

void NTAPI initialize(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        *process_pointer = fixture_constant();
}

DWORD WINAPI worker(PVOID result) {
    *static_cast<DWORD*>(result) = thread_marker++;
    return thread_marker;
}
}

#pragma section(".CRT$XLB", long, read)
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_matching_callbacks")
extern "C" {
__declspec(allocate(".CRT$XLB")) extern PIMAGE_TLS_CALLBACK const matching_callbacks[] = {initialize};
}

extern "C" std::uint32_t __fastcall fixture_receiver_bit_select(const void*);
extern "C" std::uint32_t __fastcall fixture_framed_sse(void*, std::uint32_t, void*);
extern "C" std::uint32_t __fastcall fixture_framed_x87(void*, std::uint32_t, const void*);

extern "C" std::uint32_t __fastcall fixture_receiver_masked_load(void*);
extern "C" std::uint32_t __fastcall fixture_receiver_dirty_state(void*);

extern "C" std::uint32_t __fastcall fixture_stack_boolean(void*, std::uint32_t, std::uint32_t);
extern "C" std::uint32_t __fastcall fixture_stack_order(
    void*, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t);

extern "C" std::uintptr_t __cdecl fixture_stack_sse_copy(void*, std::uint32_t);

int main() {
    std::uint32_t scalar_cells[] = {0x11223344u, 0u, 0x55667788u};
    const std::uint32_t scalar_bits = 0x7fa12345u;
    std::uint32_t xmm_seed[] = {1u, 2u, 3u, 4u}, xmm_after[4];
    std::uintptr_t scalar_pointer;
    std::uint32_t flags_before, flags_after;
    __asm {
        movups xmm0, xmm_seed
        pushfd
        pop flags_before
        push scalar_bits
        lea eax, scalar_cells
        push eax
        call fixture_stack_sse_copy
        mov scalar_pointer, eax
        pushfd
        pop flags_after
        movups xmm_after, xmm0
        add esp, 8
    }
    if (scalar_pointer != reinterpret_cast<std::uintptr_t>(scalar_cells) ||
        scalar_cells[0] != 0x11223344u || scalar_cells[1] != scalar_bits || scalar_cells[2] != 0x55667788u ||
        xmm_after[0] != scalar_bits || xmm_after[1] || xmm_after[2] || xmm_after[3] ||
        ((flags_before ^ flags_after) & 0x8d5u)) return 43;

    std::uintptr_t stack_before, stack_after;
    __asm mov stack_before, esp
    fixture_empty_plain();
    fixture_empty_zero();
    fixture_empty_pop(0xaabbccddu);
    std::uint32_t cells[] = {0x11223344u, 0u, 0x55667788u};
    const auto destination = fixture_store_argument(0xa1b2c3d4u, 0x10203040u, &cells[1]);
    std::uint32_t field_cells[77] = {0x01020304u, 0u, 0x11223344u};
    const auto value = fixture_store_field(&field_cells[76], 0x10203040u, 0xdecafbad);
    std::uint32_t adjusted_cell = 0x11223344u, adjusted_register, adjusted_flags;
    std::uintptr_t adjusted_pointer;
    __asm {
        lea eax, adjusted_cell
        push eax
        mov ecx, 0xffffff80
        mov edx, 0x10203040
        call fixture_store_adjusted
        pushfd
        pop adjusted_flags
        mov adjusted_register, ecx
        mov adjusted_pointer, eax
    }
    const unsigned char byte_cells[] = {0xa3, 0x51};
    std::uint32_t byte_eax, saved_flags;
    __asm {
        mov eax, 0x12345629
        call fixture_byte_constant
        mov byte_eax, eax
    }
    if (byte_eax != 0x123456d7u) return 8;
    __asm {
        mov eax, 0xa1b2c3d4
        push 0
        call fixture_byte_zero
        pushfd
        pop saved_flags
        mov byte_eax, eax
    }
    if (byte_eax != 0xa1b2c300u || (saved_flags & 0x8c5u) != 0x44u) return 9;
    __asm {
        mov eax, 0x91a2b3c4
        lea ecx, byte_cells[1]
        call fixture_byte_field
        mov byte_eax, eax
    }
    __asm mov stack_after, esp
    if (byte_eax != 0x91a2b3a3u) return 10;
    std::uint32_t offsets[34]{};
    offsets[0] = 0u;
    offsets[33] = 0xffffffe0u;
    if (fixture_shift_fields(&offsets[1]) != 0xffffffffu ||
        fixture_shift_stack(1u, 0x80000000u) != 0x3fffffffu) return 11;
    const std::uint32_t pointer_cells[]{0x11223344u, 0x55667788u};
    const void* receiver[]{nullptr, &pointer_cells[1]};
    if (fixture_field_address(nullptr) != 0xffffff7fu ||
        fixture_stack_pointer(pointer_cells, 0x12345678u) != pointer_cells[1] ||
        fixture_field_pointer(receiver) != pointer_cells[0]) return 12;
    const unsigned char narrow_value[] = {0x96, 0x11, 0xfe, 0x80};
    const void* narrow_pointer = &narrow_value[1];
    const void* narrow_receiver[] = {nullptr, &narrow_pointer};
    if (fixture_pointer_low_byte(narrow_receiver) != ((reinterpret_cast<std::uintptr_t>(narrow_pointer) & 0xffffff00u) | 0x96u) ||
        fixture_pointer_signed_word(0, narrow_pointer) != 0xffff80feu ||
        fixture_pointer_unsigned_word(narrow_pointer) != 0x80feu) return 17;
    std::uint32_t range[] = {0x11223344u, 0, 0, 0};
    const auto alias = reinterpret_cast<std::uintptr_t>(&range[3]);
    if (fixture_publish_range(range, 0, &range[3]) != alias + 256u || range[0] != 0x11223344u ||
        range[1] != alias || range[2] != alias + 256u || range[3] != alias) return 18;
    const auto indexed_base = reinterpret_cast<std::uintptr_t>(&pointer_cells[1]) - 0x154u;
    const std::uint32_t address_receiver[] = {0u, 0xfffffff0u};
    if (fixture_indexed_dword(indexed_base, 0, 0xaau, 0x40000001u) != pointer_cells[1] ||
        fixture_indexed_address(reinterpret_cast<std::uintptr_t>(address_receiver), 0, 3) != 0x20u) return 19;
    unsigned char overlapping[] = {0x11, 0, 0, 0, 0, 0, 0x22};
    if (fixture_copy_overlapping(&overlapping[1], 0, 0x123456ab, 0x99887766) != 0x123456abu ||
        overlapping[0] != 0x11 || overlapping[1] != 0xab || overlapping[2] != 0x66 ||
        overlapping[3] != 0x77 || overlapping[4] != 0x88 || overlapping[5] != 0x99 || overlapping[6] != 0x22) return 20;
    std::uint32_t framed_values[] = {0x11223344u, 0xaabbccddu};
    if (fixture_framed_zero() != 0 || fixture_framed_load(&framed_values[1]) != framed_values[0] ||
        fixture_stack_sub(3u, 1u) != 0xfffffffeu || fixture_x87_one() != 1.0) return 21;
    unsigned char decision[] = {0x74, 0x80};
    if (fixture_branch_growth(0) != 1 || fixture_branch_growth(0x80000001u) != 2 ||
        fixture_branch_signed_byte(decision) != 0) return 22;
    decision[1] = 0xff;
    if (fixture_branch_signed_byte(decision) != 0x12345678u || decision[0] != 0x74) return 23;
    std::uint32_t terminal_link = 0;
    const void* pointer_link = &terminal_link;
    if (fixture_guarded_load(&pointer_link) != 0) return 24;
    terminal_link = 0xfffffffdu;
    if (fixture_guarded_load(&pointer_link) != 1) return 25;
    pointer_link = nullptr;
    if (fixture_guarded_load(&pointer_link) != 0) return 26;
    const std::uint32_t fill_seed = 0x92345678u;
    std::uint32_t fill_words[] = {1, 2, 3, 4};
    if (fixture_repeated_fill(&fill_words[1], 0, &fill_seed) != fill_seed ||
        fill_words[1] != 2 || fill_words[2] != 3) return 27;
    if (fixture_repeated_fill(&fill_words[1], 2, &fill_seed) != fill_seed ||
        fill_words[0] != 1 || fill_words[1] != fill_seed || fill_words[2] != fill_seed || fill_words[3] != 4) return 28;
    const std::uint32_t compared_pointee = 0xffffff04u;
    std::uintptr_t compared_receiver[] = {0x12345678u, 0x12345678u,
        reinterpret_cast<std::uintptr_t>(&compared_pointee) + 4};
    if (fixture_receiver_compare(compared_receiver) != 0) return 29;
    compared_receiver[1] = 0u;
    compared_receiver[2] = 0u;
    if (fixture_receiver_compare(compared_receiver) != 0x12345674u) return 30;
    std::uint32_t ordered_copy[] = {11, 22, 33, 44, 55, 66};
    if (fixture_ordered_receiver_copy(ordered_copy, 0, ordered_copy + 1) != ordered_copy + 1 ||
        ordered_copy[0] != 11 || ordered_copy[1] != 11 || ordered_copy[2] != 11 ||
        ordered_copy[3] != 11 || ordered_copy[4] != 44 || ordered_copy[5] != 66) return 31;
    std::uint32_t bit_state[] = {0, 0, 0x44000040u};
    if (fixture_receiver_bit_select(bit_state) != 7) return 32;
    bit_state[2] = 0x44000000u;
    if (fixture_receiver_bit_select(bit_state) != 0) return 33;
    bit_state[2] = 0x40000040u;
    if (fixture_receiver_bit_select(bit_state) != 0) return 34;
    std::uint32_t scalar[] = {0, 0x80000001u, 0};
    alignas(16) std::uint32_t broadcast[4]{};
    if (fixture_framed_sse(scalar, 0, broadcast) != reinterpret_cast<std::uintptr_t>(broadcast) ||
        broadcast[0] != scalar[1] || broadcast[1] != scalar[1] ||
        broadcast[2] != scalar[1] || broadcast[3] != scalar[1]) return 35;
    float lanes[] = {1.25f, -2.0f, 3.0f, 4.0f, 5.0f};
    if (fixture_framed_x87(lanes + 1, 0, lanes) != reinterpret_cast<std::uintptr_t>(lanes) ||
        lanes[0] != 1.25f || lanes[1] != 1.25f || lanes[2] != 1.25f ||
        lanes[3] != 1.25f || lanes[4] != 5.0f) return 36;
    std::uint32_t masked[] = {0x11111111u, 0x22222222u, 0xffffffa0u, 0x44444444u};
    if (fixture_receiver_masked_load(masked) != 5 || masked[2] != 0xffffffa0u) return 37;
    if (fixture_receiver_dirty_state(masked) != 9 || masked[1] != 9 ||
        masked[3] != 0x444444c4u || masked[0] != 0x11111111u || masked[2] != 0xffffffa0u) return 38;
    masked[3] = 0x44444444u;
    if (fixture_receiver_dirty_state(masked) != 9 || masked[3] != 0x44444444u) return 39;
    std::uint32_t stack_boolean[] = {1, 2, 3, 4};
    if (fixture_stack_boolean(stack_boolean, 0, 0x100) != 0 || stack_boolean[2] != 0 ||
        stack_boolean[3] != 0 || stack_boolean[0] != 1 || stack_boolean[1] != 2) return 40;
    stack_boolean[3] = 0xaabbccddu;
    if (fixture_stack_boolean(stack_boolean, 0, 0x180) != 1 || stack_boolean[2] != 1 ||
        stack_boolean[3] != 0) return 41;
    std::uint32_t alias_result, second_word, third_word;
    __asm {
        sub esp, 8
        push 0x48000000
        push 0x0a0a0a0a0
        push 0x12345678
        mov ecx, esp
        call fixture_stack_order
        mov alias_result, eax
        mov ecx, [esp]
        mov edx, [esp + 4]
        mov second_word, ecx
        mov third_word, edx
        add esp, 8
    }
    if (alias_result != 0x12345678u || second_word != 0xa0a0a0a0u || third_word != 0x12345678u) return 42;
    unsigned char immediate_byte[]{0x11, 0x22, 0x33};
    std::uint32_t immediate_receiver[]{0x13579bdfu, 0xaabbccddu};
    std::uint32_t immediate_stack[34]{};
    std::uint32_t relocated{};
    fixture_store_byte(immediate_byte);
    fixture_store_relocated(&relocated);
    if (immediate_byte[0] != 0x11 || immediate_byte[1] != 0x96 || immediate_byte[2] != 0x33 ||
        relocated != reinterpret_cast<std::uintptr_t>(&fixture_constant) ||
        fixture_store_return_receiver(&immediate_receiver[1]) != reinterpret_cast<std::uintptr_t>(&immediate_receiver[1]) ||
        immediate_receiver[0] != 0x89abcdefu || immediate_receiver[1] != 0xaabbccddu ||
        fixture_store_immediate_stack(0x1234, immediate_stack) != reinterpret_cast<std::uintptr_t>(immediate_stack) ||
        immediate_stack[31] != 0 || immediate_stack[32] != 0xedcba987u || immediate_stack[33] != 0) return 13;
    std::uint32_t counter_cells[]{0x11223344u, 0xffffffffu, 0x55667788u};
    if (fixture_atomic_increment(counter_cells) != 0 || counter_cells[1] != 0 ||
        fixture_atomic_increment(counter_cells) != 1 || counter_cells[1] != 1 ||
        counter_cells[0] != 0x11223344u || counter_cells[2] != 0x55667788u) return 14;
    std::uint32_t bool_cells[203]{};
    if (fixture_boolean_field(bool_cells) != 0) return 15;
    bool_cells[202] = 0x80000000u;
    if (fixture_boolean_field(bool_cells) != 1 || bool_cells[202] != 0x80000000u) return 16;
    if (adjusted_register != 0 || adjusted_cell != 0 || (adjusted_flags & 0x8c5u) != 0x45u ||
        adjusted_pointer != reinterpret_cast<std::uintptr_t>(&adjusted_cell)) return 7;
    if (value != 0xdecafbadu || field_cells[0] != 0x01020304u ||
        field_cells[1] != 0xdecafbadu || field_cells[2] != 0x11223344u) return 6;
    if (destination != reinterpret_cast<std::uintptr_t>(&cells[1]) ||
        cells[0] != 0x11223344u || cells[1] != 0xa1b2c3d4u || cells[2] != 0x55667788u) return 5;
    if (stack_before != stack_after) return 4;

    FixtureContext context{{}, 0xfedcba98u};
    Win2WinSehOutcome normal{}, raised{};
    fixture_observe(false, &normal);
    fixture_observe(true, &raised);

    const DWORD initial = thread_marker++;
    DWORD worker_initial{}, worker_final{};
    HANDLE thread = CreateThread(nullptr, 0, worker, &worker_initial, 0, nullptr);
    if (!thread) return 2;
    const DWORD wait = WaitForSingleObject(thread, INFINITE);
    const BOOL queried = GetExitCodeThread(thread, &worker_final);
    CloseHandle(thread);
    if (wait != WAIT_OBJECT_0 || !queried) return 3;

    const auto field = fixture_field(&context);
    const auto marker = *process_pointer;
    std::printf("%08lx %08x %lu %lu %lu %lu %08lx %u %u %u %u\n",
                marker, field, initial, thread_marker, worker_initial, worker_final, raised.code,
                normal.finally_calls, raised.finally_calls, unsigned(normal.returned), unsigned(raised.returned));
    return (marker == 0x1f2e3d4cu && field == context.value && initial == 0x20 &&
            thread_marker == 0x21 && worker_initial == 0x20 && worker_final == 0x21 &&
            normal.code == 0 && normal.finally_calls == 1 && normal.returned &&
            raised.code == fixture_exception && raised.finally_calls == 1 && !raised.returned) ? 0 : 1;
}
