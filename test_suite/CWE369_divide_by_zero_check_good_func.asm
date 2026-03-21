; CWE-369: guarded division
; Inputs:
;   R1 = dividend
;   R2 = divisor
; Outputs:
;   R16 = quotient when safe, 0 otherwise
;   R17 = remainder when safe, 0 otherwise
;   R20 = 0 on safe path, 2 if zero divisor was prevented

start:
    ldi r20, 0
    mov r16, r1
    tst r2
    breq divzero
    div r16, r2
    jmp done

divzero:
    clr r16
    clr r17
    ldi r20, 2

done:
    jmp done
