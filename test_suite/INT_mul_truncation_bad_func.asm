; Integer bug: multiplication result truncated to one byte
; Inputs:
;   R1 = lhs
;   R2 = rhs
; Output:
;   R16 = low byte of the product
;

start:
    mov r31, r1
    mul r31, r2
    mov r16, r31

done:
    jmp done
