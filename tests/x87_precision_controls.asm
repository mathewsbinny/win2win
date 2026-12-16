.686p
.model flat, C

; Each row holds FCW, operation, binary64 source, raw 80-bit result and
; FSW masked to TOP, C1 and the precision exception bit.
CHECK_ROW MACRO control, operation, operand, significand, sign_exponent, status
    WORD control, operation
    QWORD operand, significand
    WORD sign_exponent, status
ENDM

.const
ALIGN 4
rows_begin LABEL BYTE
    ; 24 bits, round nearest-even
    CHECK_ROW 07Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 07Fh, 00h, 03E70000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-24
    CHECK_ROW 07Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 07Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 07Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 24 bits, round downward
    CHECK_ROW 047Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 047Fh, 00h, 03E70000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-24
    CHECK_ROW 047Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 047Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 047Fh, 01h, 03FF0000000000000h, 00h, 08000h, 03800h ; 1 - 1
    ; 24 bits, round upward
    CHECK_ROW 087Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 087Fh, 00h, 03E70000000000000h, 08000010000000000h, 03FFFh, 03A20h ; 1 + 2^-24
    CHECK_ROW 087Fh, 00h, 03CA0000000000000h, 08000010000000000h, 03FFFh, 03A20h ; 1 + 2^-53
    CHECK_ROW 087Fh, 00h, 03BF0000000000000h, 08000010000000000h, 03FFFh, 03A20h ; 1 + 2^-64
    CHECK_ROW 087Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 24 bits, round toward zero
    CHECK_ROW 0C7Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 0C7Fh, 00h, 03E70000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-24
    CHECK_ROW 0C7Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 0C7Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 0C7Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 53 bits, round nearest-even
    CHECK_ROW 027Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 027Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 027Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 027Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 027Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 53 bits, round downward
    CHECK_ROW 067Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 067Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 067Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 067Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 067Fh, 01h, 03FF0000000000000h, 00h, 08000h, 03800h ; 1 - 1
    ; 53 bits, round upward
    CHECK_ROW 0A7Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 0A7Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 0A7Fh, 00h, 03CA0000000000000h, 08000000000000800h, 03FFFh, 03A20h ; 1 + 2^-53
    CHECK_ROW 0A7Fh, 00h, 03BF0000000000000h, 08000000000000800h, 03FFFh, 03A20h ; 1 + 2^-64
    CHECK_ROW 0A7Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 53 bits, round toward zero
    CHECK_ROW 0E7Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 0E7Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 0E7Fh, 00h, 03CA0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-53
    CHECK_ROW 0E7Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 0E7Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 64 bits, round nearest-even
    CHECK_ROW 037Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 037Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 037Fh, 00h, 03CA0000000000000h, 08000000000000400h, 03FFFh, 03800h ; 1 + 2^-53
    CHECK_ROW 037Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 037Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 64 bits, round downward
    CHECK_ROW 077Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 077Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 077Fh, 00h, 03CA0000000000000h, 08000000000000400h, 03FFFh, 03800h ; 1 + 2^-53
    CHECK_ROW 077Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 077Fh, 01h, 03FF0000000000000h, 00h, 08000h, 03800h ; 1 - 1
    ; 64 bits, round upward
    CHECK_ROW 0B7Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 0B7Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 0B7Fh, 00h, 03CA0000000000000h, 08000000000000400h, 03FFFh, 03800h ; 1 + 2^-53
    CHECK_ROW 0B7Fh, 00h, 03BF0000000000000h, 08000000000000001h, 03FFFh, 03A20h ; 1 + 2^-64
    CHECK_ROW 0B7Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; 64 bits, round toward zero
    CHECK_ROW 0F7Fh, 00h, 03E80000000000000h, 08000010000000000h, 03FFFh, 03800h ; 1 + 2^-23
    CHECK_ROW 0F7Fh, 00h, 03E70000000000000h, 08000008000000000h, 03FFFh, 03800h ; 1 + 2^-24
    CHECK_ROW 0F7Fh, 00h, 03CA0000000000000h, 08000000000000400h, 03FFFh, 03800h ; 1 + 2^-53
    CHECK_ROW 0F7Fh, 00h, 03BF0000000000000h, 08000000000000000h, 03FFFh, 03820h ; 1 + 2^-64
    CHECK_ROW 0F7Fh, 01h, 03FF0000000000000h, 00h, 00h, 03800h ; 1 - 1
    ; Exact signed-zero operands, including multiplication and reverse division.
    CHECK_ROW 07Fh, 00h, 00h, 08000000000000000h, 03FFFh, 03800h
    CHECK_ROW 047Fh, 00h, 08000000000000000h, 08000000000000000h, 03FFFh, 03800h
    CHECK_ROW 0A7Fh, 01h, 00h, 08000000000000000h, 03FFFh, 03800h
    CHECK_ROW 0F7Fh, 01h, 08000000000000000h, 08000000000000000h, 03FFFh, 03800h
    CHECK_ROW 027Fh, 02h, 00h, 00h, 00h, 03800h
    CHECK_ROW 077Fh, 02h, 08000000000000000h, 00h, 08000h, 03800h
    CHECK_ROW 087Fh, 03h, 00h, 00h, 00h, 03800h
    CHECK_ROW 0E7Fh, 03h, 08000000000000000h, 00h, 08000h, 03800h
rows_end LABEL BYTE
row_bytes EQU 24
single_nearest WORD 007Fh
extended_nearest WORD 037Fh
single_halfway QWORD 3E70000000000000h

.data
stored_result BYTE 10 DUP (0)
stored_control WORD 0

.code
PUBLIC probe
probe PROC
    push esi
    push ebx
    mov esi, OFFSET rows_begin
    xor ebx, ebx
    fninit

next_case:
    fnclex
    fldcw WORD PTR [esi]
    fnstcw stored_control
    mov ax, WORD PTR [esi]
    cmp ax, stored_control
    jne case_failed

    fld1
    movzx eax, WORD PTR [esi+2]
    cmp eax, 1
    je subtract_one
    cmp eax, 2
    je multiply_one
    cmp eax, 3
    je divide_by_one
    fadd QWORD PTR [esi+4]
    jmp observe
subtract_one:
    fsub QWORD PTR [esi+4]
    jmp observe
multiply_one:
    fmul QWORD PTR [esi+4]
    jmp observe
divide_by_one:
    fdivr QWORD PTR [esi+4]
observe:
    fnstsw ax
    and eax, 3A20h
    cmp ax, WORD PTR [esi+22]
    jne case_failed

    fstp TBYTE PTR stored_result
    mov eax, DWORD PTR [esi+12]
    cmp eax, DWORD PTR stored_result
    jne case_failed
    mov eax, DWORD PTR [esi+16]
    cmp eax, DWORD PTR stored_result[4]
    jne case_failed
    mov ax, WORD PTR [esi+20]
    cmp ax, WORD PTR stored_result[8]
    jne case_failed
    fnstsw ax
    and eax, 3820h
    movzx edx, WORD PTR [esi+22]
    and edx, 0020h
    cmp eax, edx
    jne case_failed

    inc ebx
    add esi, row_bytes
    cmp esi, OFFSET rows_end
    jne next_case

    ; Switching from 24-bit to 64-bit precision retains the increment
    ; on the next add and leaves the earlier masked precision flag set.
    fnclex
    fldcw single_nearest
    fld1
    fadd QWORD PTR single_halfway
    fstp TBYTE PTR stored_result
    fnstsw ax
    and eax, 3820h
    cmp eax, 0020h
    jne case_failed
    fldcw extended_nearest
    fld1
    fadd QWORD PTR single_halfway
    fstp TBYTE PTR stored_result
    cmp DWORD PTR stored_result, 0
    jne case_failed
    cmp DWORD PTR stored_result[4], 80000080h
    jne case_failed
    cmp WORD PTR stored_result[8], 3FFFh
    jne case_failed
    fnstsw ax
    and eax, 3820h
    cmp eax, 0020h
    jne case_failed

    mov eax, 42
    jmp done
case_failed:
    lea eax, [ebx+100]
done:
    pop ebx
    pop esi
    ret
probe ENDP
END
