; CWE-190: guarded 16-bit increment
; Inputs:
;   R1 = low byte
;   R2 = high byte
; Outputs:
;   R16:R17 = incremented value when safe, 0 otherwise
;   R20 = 0 on safe path, 1 if increment would overflow

start:
    ldi r20, 0
    mov r16, r1
    mov r17, r2
    cpi r17, 0xFF
    brne safe_add
    cpi r16, 0xFF
    breq overflow

safe_add:
    adiw r16, 1
    jmp done

overflow:
    clr r16
    clr r17
    ldi r20, 1

done:
    jmp done
