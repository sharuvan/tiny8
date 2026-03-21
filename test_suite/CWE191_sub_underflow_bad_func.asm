; CWE-191: unchecked subtraction underflow
; Inputs:
;   R1 = lhs
;   R2 = rhs
; Output:
;   R16 = (R1 - R2) mod 256

start:
    mov r16, r1
    sub r16, r2

done:
    jmp done
