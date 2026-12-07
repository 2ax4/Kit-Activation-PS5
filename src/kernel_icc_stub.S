.intel_syntax noprefix
.text
.global kernel_icc_stub
.type kernel_icc_stub, @function
kernel_icc_stub:
    push r12
    mov r12, rdi
    movabs rdi, 0x5555555555555555
    mov rsi, rdi
    movabs rax, 0x4444444444444444
    call rax
    or eax, 0x25000000
    mov qword ptr [r12 + 0x408], rax
    xor eax, eax
    pop r12
    ret

    .org 0x400, 0x00
icc_message:
    .zero 0x800
.size kernel_icc_stub, .-kernel_icc_stub
