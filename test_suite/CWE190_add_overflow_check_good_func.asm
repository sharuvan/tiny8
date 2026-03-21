; CWE-190: checked addition
; Inputs:
;   R1 = lhs
;   R2 = rhs
; Outputs:
;   R16 = sum when safe, 0 when blocked
;   R20 = 0 on safe path, 1 if overflow was prevented

start:
    ldi r20, 0
    ldi r18, 0xFF
    sub r18, r2          ; r18 = 255 - rhs
    cp r18, r1
    brcs overflow        ; overflow if lhs > 255 - rhs
    mov r16, r1
    add r16, r2
    jmp done

overflow:
    clr r16
    ldi r20, 1

done:
    jmp done
