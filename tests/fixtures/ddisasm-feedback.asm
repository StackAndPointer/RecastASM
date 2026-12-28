; SPDX-FileCopyrightText: 2026 StackAndPointer
; SPDX-License-Identifier: MIT

IFDEF PE32
    .386
    .model flat, C
ENDIF
OPTION CASEMAP:NONE

.code
PUBLIC fixture_entry
fixture_entry PROC
    xor eax, eax
    ret
fixture_entry ENDP

; The MAP identifies a procedure beginning with a breakpoint after padding.
; The preceding unreferenced blob provides a separate protocol-test target.
    DB 29 DUP (0CCh)
    DB 0B8h, 11h, 22h, 33h, 44h, 0C3h
    DB 26 DUP (0CCh)
PUBLIC fixture_hidden
fixture_hidden PROC
    int 3
    mov eax, 12776655h
    ret
fixture_hidden ENDP
    DB 32 DUP (0CCh)
END
