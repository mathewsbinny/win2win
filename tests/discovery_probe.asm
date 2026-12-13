.386
.model flat
.code

PUBLIC _probe, _primary, _alternate, _secondary, _uncalled

_probe PROC
    call _primary
    call _alternate
    call _secondary
    ret
_probe ENDP

ALIGN 4
_primary PROC
    mov eax, 9
_alternate LABEL NEAR
    add eax, 7
    ret
_primary ENDP

ALIGN 4
_secondary PROC
    xor eax, eax
    ret
_secondary ENDP

ALIGN 4
_uncalled PROC
    mov eax, 21h
    ret
_uncalled ENDP

END
