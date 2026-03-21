; GCD - Compute greatest common divisor using Euclidean algorithm
; Example: gcd(48, 18) = 6
; Output: R16 = 6

start:    
    cpi r2, 0
    breq done

loop:
    ; Compute remainder: a % b
    mov r18, r1      ; Save a
    div r1, r2      ; a / b
    mul r1, r2      ; (a / b) * b
    mov r19, r18
    sub r19, r1      ; remainder = a - (a/b)*b
    
    ; Shift: a = b, b = remainder
    mov r1, r2
    mov r2, r19
    
    cpi r2, 0
    brne loop

done:
    jmp done
