; SPDX-FileCopyrightText: 2026 StackAndPointer
; SPDX-License-Identifier: MIT

PUBLIC main

.const
shader LABEL BYTE
    DB "DXBC"
    DB 12 DUP (0)
    ; Deliberately address-shaped bytes in the header, not a relocation.
    DQ 0000000140002000h
    DD 64, 2, 40, 52
    DB "SHEX"
    DD 4, 12345678h
    DB "STAT"
    DD 4, 9ABCDEF0h

.code
main PROC
    lea rax, shader
    mov rax, QWORD PTR [rax + 16]
    ret
main ENDP
END
