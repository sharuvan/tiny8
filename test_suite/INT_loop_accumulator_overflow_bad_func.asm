; Integer bug: summing 1..N into an 8-bit accumulator
; Input:
;   R1 = N
; Output:
;   R16 = low 8 bits of the computed sum

start:
    clr r16
    ldi r11, 1
    tst r1
    breq done

loop:
    add r16, r11
    inc r11
    cp r11, r1
    brcs loop
    breq loop

done:
    jmp done
