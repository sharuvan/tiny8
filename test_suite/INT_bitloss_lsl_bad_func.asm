; Integer bug: left shift with a pending carry and a set top bit
; Input:
;   R1 = value
; Output:
;   R16 = (R1 << 1) mod 256
;

start:
    clr r11
    ldi r12, 1
    cp r11, r12          ; force carry = 1
    mov r16, r1
    lsl r16

done:
    jmp done
