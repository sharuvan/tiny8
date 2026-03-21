; CWE-191: unchecked 16-bit decrement
; Inputs:
;   R1 = low byte
;   R2 = high byte
; Outputs:
;   R16 = low result byte
;   R17 = high result byte

start:
    mov r16, r1
    mov r17, r2
    sbiw r16, 1

done:
    jmp done
