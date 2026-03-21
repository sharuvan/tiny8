; CWE-191: unchecked chained subtraction
; Inputs:
;   R1 = initial value
;   R2..R4 = values to subtract
; Output:
;   R16 = low 8 bits of R1 - R2 - R3 - R4

start:
    mov r16, r1
    sub r16, r2
    sub r16, r3
    sub r16, r4

done:
    jmp done
