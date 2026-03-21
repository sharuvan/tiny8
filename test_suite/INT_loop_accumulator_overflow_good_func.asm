; Safe variant: sum 1..N into a 16-bit accumulator
; without relying on 8-bit wraparound.
; Input:
;   R1 = N
; Outputs:
;   R16 = low byte of sum
;   R17 = high byte of sum

start:
    clr r16
    clr r17
    ldi r11, 1
    tst r1
    breq done

loop:
    mov r18, r11
    call add_byte_safe
    cp r11, r1
    breq done
    inc r11
    rjmp loop

done:
    jmp done

add_byte_safe:
    tst r18
    breq add_done

add_loop:
    cpi r16, 0xFF
    brne inc_low
    clr r16
    inc r17
    rjmp dec_value

inc_low:
    inc r16

dec_value:
    dec r18
    brne add_loop

add_done:
    ret
