; CWE-190: addition with an inherited carry bit
; Inputs:
;   R1 = lhs
;   R2 = rhs
; Output:
;   R16 = (R1 + R2 + 1) mod 256

start:
    clr r11
    ldi r12, 1
    cp r11, r12          ; set carry without touching parameter registers
    mov r16, r1
    adc r16, r2

done:
    jmp done
