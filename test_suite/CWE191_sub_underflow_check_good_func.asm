; CWE-191: guarded subtraction
; Inputs:
;   R1 = lhs
;   R2 = rhs
; Outputs:
;   R16 = difference when safe, 0 when blocked
;   R20 = 0 on safe path, 1 if subtraction would underflow

start:
    ldi r20, 0
    cp r1, r2
    brcs underflow
    mov r16, r1
    sub r16, r2
    jmp done

underflow:
    clr r16
    ldi r20, 1

done:
    jmp done
