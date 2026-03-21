; CWE-369: divide by zero without a pre-check
; Inputs:
;   R1 = dividend
;   R2 = divisor
; Outputs:
;   R16 = quotient or 0 on divide-by-zero
;   R17 = remainder when divisor is non-zero
;   R20 = 0 on normal path, 2 if DIV reported divide-by-zero

start:
    mov r16, r1
    div r16, r2
    ldi r20, 0
    brcs divzero
    jmp done

divzero:
    ldi r20, 2

done:
    jmp done
