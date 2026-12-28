; SPDX-FileCopyrightText: 2026 StackAndPointer
; SPDX-License-Identifier: MIT

OPTION CASEMAP:NONE

.code
PUBLIC fixture_entry
fixture_entry PROC
    xor eax, eax
    ret
fixture_entry ENDP

    DB 29 DUP (0CCh)

; The linker records this unreferenced entry in .pdata. The entry byte
; looks like adjacent alignment padding to a linear code classifier.
PUBLIC fixture_framed
fixture_framed PROC FRAME
    int 3
    sub rsp, 40
    .allocstack 40
    .endprolog
    xor eax, eax
    add rsp, 40
    ret
fixture_framed ENDP
    DB 31 DUP (0CCh)
END
