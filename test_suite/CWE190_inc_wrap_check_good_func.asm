; CWE-190: guarded increment
; Input:
;   R1 = value
; Outputs:
;   R16 = incremented value when safe, 0 when blocked
;   R20 = 0 on safe path, 1 if increment would overflow

start:
    ldi r20, 0
    mov r16, r1
    cpi r16, 0xFF
    breq overflow
    inc r16
    jmp done

overflow:
    clr r16
    ldi r20, 1

done:
    jmp done
