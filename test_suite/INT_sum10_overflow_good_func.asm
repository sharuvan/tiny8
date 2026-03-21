; Safe variant: accumulate all ten parameter registers into 16 bits
; without triggering 8-bit wraparound in debug mode.
; Inputs:
;   R1..R10 = values to sum
; Outputs:
;   R16 = low byte of the total
;   R17 = high byte of the total

start:
    clr r16
    clr r17

    mov r18, r1
    call add_byte_safe
    mov r18, r2
    call add_byte_safe
    mov r18, r3
    call add_byte_safe
    mov r18, r4
    call add_byte_safe
    mov r18, r5
    call add_byte_safe
    mov r18, r6
    call add_byte_safe
    mov r18, r7
    call add_byte_safe
    mov r18, r8
    call add_byte_safe
    mov r18, r9
    call add_byte_safe
    mov r18, r10
    call add_byte_safe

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
