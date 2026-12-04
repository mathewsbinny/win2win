.386
.model flat
EXTERN _ExitProcess@4:PROC
PUBLIC _probe
PUBLIC _positive_forward
PUBLIC _positive_after_return
PUBLIC _negative_other_field
PUBLIC _negative_other_object
PUBLIC _negative_overwritten
PUBLIC _negative_integer
PUBLIC _invoke_register
PUBLIC _invoke_memory
PUBLIC _store_and_invoke
PUBLIC _store_only

.data
receiver DD 8 DUP (0)
unrelated DD 8 DUP (0)

.code
_probe PROC
    call _fallback
    mov ecx, OFFSET receiver
    push OFFSET _positive_forward
    call forward
    cmp eax, 8
    jne failed
    mov ecx, OFFSET receiver
    push OFFSET _positive_after_return
    call after_return
    cmp eax, 9
    jne failed
    mov DWORD PTR [receiver+14h], OFFSET _fallback
    mov ecx, OFFSET receiver
    push OFFSET _negative_other_field
    call other_field
    cmp eax, 19
    jne failed
    mov ecx, OFFSET receiver
    push OFFSET _negative_other_object
    call other_object
    cmp eax, 19
    jne failed
    mov ecx, OFFSET receiver
    push OFFSET _negative_overwritten
    call overwritten
    cmp eax, 19
    jne failed
    mov ecx, OFFSET receiver
    push OFFSET _negative_integer
    call numeric_value
    cmp eax, 19
    jne failed
    push 0
    call _ExitProcess@4
failed:
    push 11
    call _ExitProcess@4
_probe ENDP

forward PROC
    push esi
    mov esi, ecx
    mov edx, [esp+8]
    push edx
    mov ecx, esi
    call _store_and_invoke
    pop esi
    ret 4
forward ENDP

after_return PROC
    push esi
    mov esi, ecx
    push DWORD PTR [esp+8]
    call _store_only
    mov ecx, esi
    call _invoke_memory
    pop esi
    ret 4
after_return ENDP

_store_and_invoke PROC
    mov eax, [esp+4]
    test eax, eax
    jz invoke_now
    mov [ecx+14h], eax
invoke_now:
    call _invoke_register
    ret 4
_store_and_invoke ENDP

_store_only PROC
    mov eax, [esp+4]
    mov [ecx+14h], eax
    ret 4
_store_only ENDP

other_field PROC
    mov eax, [esp+4]
    mov [ecx+18h], eax
    call _invoke_register
    ret 4
other_field ENDP

other_object PROC
    mov eax, [esp+4]
    mov edx, OFFSET unrelated
    mov [edx+14h], eax
    call _invoke_register
    ret 4
other_object ENDP

overwritten PROC
    mov eax, [esp+4]
    mov [ecx+14h], eax
    mov DWORD PTR [ecx+14h], OFFSET _fallback
    call _invoke_register
    ret 4
overwritten ENDP

numeric_value PROC
    mov eax, [esp+4]
    and eax, 16h
    mov [ecx+18h], eax
    call _invoke_register
    ret 4
numeric_value ENDP

_invoke_register PROC
    push edi
    mov edi, ecx
    mov ecx, [edi+14h]
    push 7
    call ecx
    add esp, 4
    pop edi
    ret
_invoke_register ENDP

_invoke_memory PROC
    push 7
    call DWORD PTR [ecx+14h]
    add esp, 4
    ret
_invoke_memory ENDP

_positive_forward PROC
    mov eax, [esp+4]
    add eax, 1
    ret
_positive_forward ENDP

_positive_after_return PROC
    mov eax, [esp+4]
    add eax, 2
    ret
_positive_after_return ENDP

_fallback PROC
    mov eax, 19
    ret
_fallback ENDP

_negative_other_field PROC
    mov eax, 91
    ret
_negative_other_field ENDP

_negative_other_object PROC
    mov eax, 92
    ret
_negative_other_object ENDP

_negative_overwritten PROC
    mov eax, 93
    ret
_negative_overwritten ENDP

_negative_integer PROC
    mov eax, 94
    ret
_negative_integer ENDP

END
