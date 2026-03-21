; CWE-191: guarded chained subtraction
; Inputs:
;   R1 = initial value
;   R2..R4 = values to subtract
; Outputs:
;   R16 = difference when every step is safe, 0 when blocked
;   R20 = 0 on safe path, 1 if underflow was prevented

start:
    ldi r20, 0
    mov r16, r1

    cp r16, r2
    brcs underflow
    sub r16, r2

    cp r16, r3
    brcs underflow
    sub r16, r3

    cp r16, r4
    brcs underflow
    sub r16, r4
    jmp done

underflow:
    clr r16
    ldi r20, 1

done:
    jmp done
