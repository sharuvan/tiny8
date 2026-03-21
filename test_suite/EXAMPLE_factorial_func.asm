; Factorial: compute 5!
; Output: R16 = 120

start:
    ldi r16, 1        ; result = 1
    
    ; if n <= 1, done
    cpi r1, 2
    brlt done

loop:
    ; result *= n
    mul r16, r1
    
    ; n--
    dec r1
    
    ; continue if n > 1
    cpi r1, 2
    brge loop

done:
    jmp done
