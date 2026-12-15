#include "matching_context.hpp"

extern "C" std::uint32_t __fastcall fixture_constant() {
    return 0x1f2e3d4cu;
}

extern "C" std::uint32_t __fastcall fixture_field(const void* context) {
    return static_cast<const FixtureContext*>(context)->value;
}

extern "C" __declspec(naked) void __cdecl fixture_empty_plain() {
    __asm _emit 0xc3
}

extern "C" void __cdecl fixture_empty_zero() {
}

extern "C" void __stdcall fixture_empty_pop(std::uint32_t) {
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_store_argument(std::uint32_t, std::uint32_t, std::uint32_t*) {
    __asm {
        mov eax, [esp + 4]
        mov [eax], ecx
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_store_field(void*, std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        mov [ecx - 300], eax
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_store_adjusted(std::uint32_t, std::uint32_t, std::uint32_t*) {
    __asm {
        mov eax, [esp + 4]
        add ecx, 128
        mov [eax], ecx
        ret 4
    }
}

extern "C" __declspec(naked) std::uint8_t __fastcall fixture_byte_constant() {
    __asm {
        mov al, 0xd7
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint8_t __stdcall fixture_byte_zero(std::uint32_t) {
    __asm {
        _emit 0x32
        _emit 0xc0
        ret 4
    }
}

extern "C" __declspec(naked) std::uint8_t __fastcall fixture_byte_field(const void*) {
    __asm {
        mov al, byte ptr [ecx - 1]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __cdecl fixture_shift_stack(std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 8]
        sub eax, [esp + 4]
        sar eax, 1
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_shift_fields(const void*) {
    __asm {
        mov eax, [ecx + 128]
        sub eax, [ecx - 4]
        sar eax, 5
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_field_address(const void*) {
    __asm {
        lea eax, [ecx - 129]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __stdcall fixture_stack_pointer(const void*, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        mov eax, [eax + 4]
        ret 8
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_field_pointer(const void*) {
    __asm {
        mov eax, [ecx + 4]
        mov eax, [eax - 4]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) void __fastcall fixture_store_byte(void*) {
    __asm {
        mov byte ptr [ecx + 1], 0x96
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_store_return_receiver(void*) {
    __asm {
        _emit 0x89
        _emit 0xc8
        mov dword ptr [eax - 4], 0x89abcdef
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __stdcall fixture_store_immediate_stack(std::uint32_t, void*) {
    __asm {
        mov eax, [esp + 8]
        mov dword ptr [eax + 128], 0xedcba987
        ret 8
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_atomic_increment(void*) {
    __asm {
        add ecx, 4
        mov eax, 1
        lock xadd [ecx], eax
        inc eax
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_boolean_field(void*) {
    __asm {
        _emit 0x33
        _emit 0xc0
        cmp [ecx + 808], eax
        setne al
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_pointer_low_byte(const void*) {
    __asm {
        mov eax, [ecx + 4]
        mov eax, [eax]
        mov al, byte ptr [eax - 1]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __stdcall fixture_pointer_signed_word(std::uint32_t, const void*) {
    __asm {
        mov eax, [esp + 8]
        movsx eax, word ptr [eax + 1]
        ret 8
    }
}

extern "C" __declspec(naked) std::uint32_t __cdecl fixture_pointer_unsigned_word(const void*) {
    __asm {
        mov eax, [esp + 4]
        movzx eax, word ptr [eax + 1]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_publish_range(void*, std::uint32_t, const void*) {
    __asm {
        mov eax, [esp + 4]
        mov [ecx + 12], eax
        mov eax, [eax]
        mov [ecx + 4], eax
        add eax, 256
        mov [ecx + 8], eax
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_indexed_dword(std::uintptr_t, std::uint32_t, std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 8]
        mov eax, [ecx + eax * 4 + 0x150]
        ret 8
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_indexed_address(std::uintptr_t, std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        mov ecx, [ecx + 4]
        lea eax, [eax + eax * 4]
        lea eax, [ecx + eax * 4 - 12]
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall
fixture_copy_overlapping(void*, std::uint32_t, std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        mov edx, [esp + 8]
        mov [ecx], eax
        mov [ecx + 1], edx
        ret 8
    }
}

extern "C" __declspec(naked) std::uint32_t __cdecl fixture_framed_zero() {
    __asm {
        push ebp
        mov ebp, esp
        xor eax, eax
        pop ebp
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __stdcall fixture_framed_load(void*) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, [ebp + 8]
        mov eax, [eax - 4]
        leave
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __cdecl fixture_stack_sub(std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 8]
        sub eax, [esp + 4]
        _emit 0xc3
    }
}

extern "C" __declspec(naked) double __cdecl fixture_x87_one() {
    __asm {
        fld1
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __stdcall fixture_branch_growth(std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        test eax, eax
        jbe when_zero
        add eax, eax
        ret 4
    when_zero:
        mov eax, 1
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_branch_signed_byte(const void*) {
    __asm {
        cmp byte ptr [ecx + 1], -1
        jl below_minus_one
        mov eax, 0x12345678
        _emit 0xc3
    below_minus_one:
        xor eax, eax
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_guarded_load(const void*) {
    __asm {
        mov eax, [ecx]
        test eax, eax
        jz empty_link
        mov eax, [eax]
        test eax, eax
        jz empty_link
        add eax, 4
        _emit 0xc3
    empty_link:
        xor eax, eax
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __cdecl fixture_repeated_fill(void*, std::uint32_t, const void*) {
    __asm {
        mov ecx, [esp + 8]
        test ecx, ecx
        mov eax, [esp + 12]
        mov eax, [eax]
        jbe finished_fill
        push edi
        mov edi, [esp + 8]
        rep stosd
        pop edi
    finished_fill:
        _emit 0xc3
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_receiver_compare(const void*) {
    __asm {
        mov eax, [ecx]
        mov edx, [ecx + 4]
        cmp eax, edx
        mov ecx, [ecx + 8]
        jne different_fields
        sub ecx, 4
        mov ecx, [ecx]
        lea eax, [ecx + 0xfc]
        _emit 0xc3
    different_fields:
        add eax, -4
        _emit 0xc3
    }
}

extern "C" __declspec(naked) void* __fastcall fixture_ordered_receiver_copy(const void*, std::uint32_t, void*) {
    __asm {
        mov eax, [esp + 4]
        mov edx, [ecx]
        mov [eax], edx
        mov edx, [ecx + 4]
        mov [eax + 4], edx
        mov edx, [ecx + 8]
        mov ecx, [ecx + 12]
        mov [eax + 8], edx
        mov [eax + 12], ecx
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_receiver_bit_select(const void*) {
    __asm {
        mov eax, [ecx + 8]
        mov ecx, eax
        and ecx, 0x4c000000
        cmp ecx, 0x44000000
        jne reject
        shr eax, 5
        not al
        test al, 2
        jne reject
        mov eax, 7
        ret
    reject:
        xor eax, eax
        ret
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_framed_sse(void*, std::uint32_t, void*) {
    __asm {
        push ebp
        mov ebp, esp
        and esp, -16
        movss xmm0, dword ptr [ecx + 4]
        mov eax, [ebp + 8]
        shufps xmm0, xmm0, 0
        movaps [eax], xmm0
        mov esp, ebp
        pop ebp
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_framed_x87(void*, std::uint32_t, const void*) {
    __asm {
        push ebp
        mov ebp, esp
        and esp, -16
        mov eax, [ebp + 8]
        fld dword ptr [eax]
        fstp dword ptr [ecx]
        fld dword ptr [eax + 4]
        fstp dword ptr [ecx + 4]
        fld dword ptr [eax + 8]
        fstp dword ptr [ecx + 8]
        mov esp, ebp
        pop ebp
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_receiver_masked_load(void*) {
    __asm {
        mov eax, [ecx + 8]
        shr eax, 5
        and eax, 7
        ret
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_receiver_dirty_state(void*) {
    __asm {
        mov eax, 9
        cmp [ecx + 4], eax
        je unchanged
        or word ptr [ecx + 12], 0x80
        mov [ecx + 4], eax
    unchanged:
        ret
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_stack_boolean(void*, std::uint32_t, std::uint32_t) {
    __asm {
        xor eax, eax
        cmp byte ptr [esp + 4], al
        mov dword ptr [ecx + 12], 0
        setne al
        mov [ecx + 8], eax
        ret 4
    }
}

extern "C" __declspec(naked) std::uint32_t __fastcall fixture_stack_order(
    void*, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        mov edx, [esp + 8]
        mov [ecx + 8], eax
        mov eax, [esp + 12]
        mov [ecx + 12], edx
        mov [ecx + 16], eax
        ret 12
    }
}

extern "C" __declspec(naked) std::uintptr_t __cdecl fixture_stack_sse_copy(void*, std::uint32_t) {
    __asm {
        mov eax, [esp + 4]
        movss xmm0, dword ptr [esp + 8]
        movss dword ptr [eax + 4], xmm0
        _emit 0xc3
    }
}
