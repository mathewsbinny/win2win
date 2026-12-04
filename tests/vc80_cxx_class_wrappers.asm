.386
.model flat
EXTERN _vc80_throw:DWORD
EXTERN _vc80_frame:DWORD
EXTERN _thrown_object:DWORD
PUBLIC __CxxThrowException@8
PUBLIC ___CxxFrameHandler3
.code
__CxxThrowException@8 PROC
    mov eax, DWORD PTR [esp+4]
    mov DWORD PTR [_thrown_object], eax
    jmp DWORD PTR [_vc80_throw]
__CxxThrowException@8 ENDP
___CxxFrameHandler3 PROC
    jmp DWORD PTR [_vc80_frame]
___CxxFrameHandler3 ENDP
END
