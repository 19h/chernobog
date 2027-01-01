/* Loops whose condition has a known value in the first round only, for
 * tests/ida_counted_loops_probe.py. Every function but `decided` needs both ways of each
 * branch. A symbol NAME_end stands behind the last instruction of NAME. */
.intel_syntax noprefix
.text

.macro BEGIN name
.p2align 4, 0xcc
.globl \name
.type \name, @function
\name:
.endm

.macro END name
.globl \name\()_end
\name\()_end:
.endm

/* The branch leads back itself, and what is before the loop is near. */
BEGIN down
    mov edx, 5
1:  lea edi, [rdi+rdi*2+1]
    sub edx, 1
    jnz 1b
    mov eax, edi
    ret
END down

BEGIN up
    xor ecx, ecx
1:  add eax, edi
    inc rcx
    cmp rcx, 5
    jne 1b
    ret
END up

/* To the instruction directly before the branch, and to the branch itself. */
BEGIN short
    mov ecx, 3
1:  dec ecx
    jnz 1b
    ret
END short

BEGIN same
    cmp esp, esp
1:  jnz 1b
    ret
END same

/* The way back enters an instruction between the start value and the condition. */
BEGIN middle
    mov ecx, 4
    mov eax, 1
1:  add eax, eax
    dec ecx
    jnz 1b
    ret
END middle

BEGIN nested
    mov edx, 3
1:  mov ecx, 2
2:  inc eax
    dec ecx
    jnz 2b
    dec edx
    jnz 1b
    ret
END nested

/* A jump that IDA finds later leads back to the condition. */
BEGIN above
    xor ecx, ecx
1:  cmp ecx, 5
    jae 2f
    add eax, ecx
    inc ecx
    jmp 1b
2:  ret
END above

/* The way back is a branch that is always taken, so the analysis itself adds its reference. */
BEGIN entered
    xor ecx, ecx
1:  inc ecx
    cmp ecx, 3
    jne 2f
    mov eax, ecx
    ret
2:  xor edx, edx
    jz 1b
END entered
    .byte 0xe8, 0x11

/* A control: the condition is the same for every input. */
BEGIN decided
    xor eax, eax
    jz 1f
    .byte 0xe8, 0x11
1:  lea eax, [rdi+9]
    ret
END decided

/* The same for a branch that is never taken, where only this branch leads to what follows. */
BEGIN passed
    xor eax, eax
    jnz 1f
    lea eax, [rdi+9]
    ret
END passed
1:  .byte 0xe8, 0x11

/* What follows a call is there only when the called function returns. */
BEGIN callers
    mov edi, 7
    call down
    mov edi, eax
    call up
    call short
    call middle
    call nested
    call above
    call entered
    call decided
    mov edi, eax
    call passed
    ret
END callers

BEGIN last
    call passed
    ret
END last

.globl _start
_start:
    call callers
    call last
    mov edi, eax
    mov eax, 60
    syscall
    hlt
.section .note.GNU-stack, "", @progbits
