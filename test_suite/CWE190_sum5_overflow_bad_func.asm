; CWE-190: unchecked overflow across five input values
; Inputs:
;   R1..R5 = values to sum
; Output:
;   R16 = low 8 bits of R1 + R2 + R3 + R4 + R5

start:
    mov r16, r1
    add r16, r2
    add r16, r3
    add r16, r4
    add r16, r5

done:
    jmp done
