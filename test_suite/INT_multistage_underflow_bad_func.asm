; Bounded-budget cmp benchmark:
; trigger underflow only after three non-boundary compare gates and a non-zero test.
; Inputs:
;   R1, R2, R3, R4
; Output:
;   R16 = underflowed result from the final dangerous step

start:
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

    clr r19
    dec r19
    mov r16, r19

done:
    jmp done
