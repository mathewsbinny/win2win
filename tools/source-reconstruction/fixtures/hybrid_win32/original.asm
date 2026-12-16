.386
.model flat, C
option casemap:none

ExitProcess PROTO STDCALL :DWORD
PUBLIC original_initialize, original_base, original_run
PUBLIC original_base_end, original_initialize_end
PUBLIC write_encoded, write_low_word, write_checksum, call_base

.code
fixture_entry PROC
    sub esp, 12
    mov ecx, esp
    push 1
    call original_initialize
    xor ecx, ecx
    cmp eax, esp
    jne failed
    cmp dword ptr [eax], 05a5aa5a4h
    je done
failed:
    inc ecx
done:
    push ecx
    call ExitProcess
fixture_entry ENDP

original_base PROC
    mov eax, ecx
    mov edx, [esp+4]
write_low_word LABEL NEAR
    mov [eax+8], dx
    xor edx, 05a5aa5a5h
write_encoded LABEL NEAR
    mov [eax], edx
    ret 4
original_base ENDP
original_base_end LABEL NEAR

original_initialize PROC
    push dword ptr [esp+4]
call_base LABEL NEAR
    call original_base
    mov edx, [eax]
    rol edx, 7
write_checksum LABEL NEAR
    mov [eax+4], edx
    ret 4
original_initialize ENDP
original_initialize_end LABEL NEAR

original_run PROC
    mov ecx, [esp+4]
    push dword ptr [esp+8]
    call original_initialize
    ret
original_run ENDP

END
