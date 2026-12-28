; SPDX-FileCopyrightText: 2026 StackAndPointer
; SPDX-License-Identifier: MIT

PUBLIC entry
PUBLIC _load_config_used

.code
check_entry PROC
    ret
check_entry ENDP
dispatch_entry PROC
    jmp rax
dispatch_entry ENDP
ALIGN 16
target PROC
    xor eax, eax
    ret
target ENDP
ALIGN 16
entry PROC
    lea rax, target
    jmp QWORD PTR [dispatch_slot]
entry ENDP

.const
ALIGN 8
check_slot QWORD OFFSET check_entry
dispatch_slot QWORD OFFSET dispatch_entry
gfids LABEL DWORD
IFNDEF OMIT_TARGET
    DWORD IMAGEREL target
ENDIF
    DWORD IMAGEREL entry
gfids_count EQU ($ - gfids) / 4
ALIGN 8
_load_config_used LABEL BYTE
    DWORD 0138h
    BYTE 108 DUP(0)
    QWORD OFFSET check_slot
    QWORD OFFSET dispatch_slot
    QWORD OFFSET gfids
    QWORD gfids_count
    DWORD 10500h
    BYTE 164 DUP(0)
END
