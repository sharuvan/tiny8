; Power: compute 3^4
; Output: R16 = 81

start:    
    ; save base
    mov r18, r1
    
    ; if exp == 0, result = 1
    cpi r2, 0
    breq exp_zero
    
    ; if exp == 1, done
    cpi r2, 1
    breq done
    
    ; counter = 1
    ldi r19, 1

loop:
    ; result *= base
    mul r1, r18
    
    ; counter++
    inc r19
    
    ; continue if counter < exp
    cp r19, r2
    brlt loop
    
    jmp done

exp_zero:
    ldi r1, 1

done:
    jmp done
