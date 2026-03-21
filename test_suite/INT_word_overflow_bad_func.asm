; Bounded-budget cmp benchmark:
; trigger 16-bit overflow only after matching two non-boundary constants and a non-zero test.
; Inputs:
;   R1 = low byte compare value
;   R2 = high byte compare value
;   R3 = must be non-zero
; Outputs:
;   R16, R17 = wrapped 16-bit result after ADIW

start:
    mov r16, r1
    cpi r16, 173
    brne done

    mov r17, r2
    cpi r17, 91
    brne done

    mov r18, r3
    tst r18
    breq done

    ldi r16, 0xFF
    ldi r17, 0xFF
    adiw r16, 1

done:
    jmp done
