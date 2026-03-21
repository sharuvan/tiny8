; Safe variant of the bounded-budget comparison benchmark.
; Inputs:
;   R1, R2, R3, R4
; Outputs:
;   R16, R17, R18, R19 = copied compare-stage values
;   R20 = 1 if all compare gates are satisfied and the dangerous step is blocked

start:
    ldi r20, 0

    mov r16, r1
    cpi r16, 173
    brne done

    mov r17, r2
    cpi r17, 91
    brne done

    mov r18, r3
    cpi r18, 201
    brne done

    mov r19, r4
    tst r19
    breq done

    ldi r20, 1

done:
    jmp done
