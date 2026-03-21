; CWE-191: unchecked decrement wraparound
; Input:
;   R1 = value
; Output:
;   R16 = (R1 - 1) mod 256

start:
    mov r16, r1
    dec r16

done:
    jmp done
