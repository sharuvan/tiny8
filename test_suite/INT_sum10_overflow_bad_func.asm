; Integer bug: unchecked accumulation across all ten parameter registers
; Inputs:
;   R1..R10 = values to sum
; Output:
;   R16 = low 8 bits of the total

start:
    clr r16
    add r16, r1
    add r16, r2
    add r16, r3
    add r16, r4
    add r16, r5
    add r16, r6
    add r16, r7
    add r16, r8
    add r16, r9
    add r16, r10

done:
    jmp done
