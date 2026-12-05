;
;   @file EfiAsm.nasm
;
;   @brief EFI specific NASM-written functions. NASM port of EfiAsm.asm.
;
;   @author Satoshi Tanda
;
;   @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
;
    DEFAULT REL
    SECTION .text

extern ASM_PFX(HandleHostException)

%macro PUSHAQ 0
        push    rax
        push    rcx
        push    rdx
        push    rbx
        push    rbp
        push    rsi
        push    rdi
        push    r8
        push    r9
        push    r10
        push    r11
        push    r12
        push    r13
        push    r14
        push    r15
%endmacro

%macro POPAQ 0
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     r11
        pop     r10
        pop     r9
        pop     r8
        pop     rdi
        pop     rsi
        pop     rbp
        pop     rbx
        pop     rdx
        pop     rcx
        pop     rax
%endmacro

;
; Pushes the interrupt number. The encoding must be "push imm8" (2 bytes) for
; numbers up to 0x7f and "push imm32" (5 bytes) after that, as InitializeHostIdt
; computes the address of each stub assuming those sizes.
;
%macro PUSH_VECTOR 1
%if %1 < 0x80
        push    strict byte %1
%else
        push    strict dword %1
%endif
%endmacro

;
; Generates the default exception handler code for the given interrupt/exception
; number. The generated code assumes that the interrupt/exception does not push
; error code. 9 bytes (up to 0x7f) or 12 bytes (after that).
;
%macro INTERRUPT_HANDLER 1
        push    strict byte 0
        PUSH_VECTOR %1
        jmp     strict near AsmCommonExceptionHandler
%endmacro

;
; Generates the default exception handler code for the given interrupt/exception
; number. The generated code assumes that the interrupt/exception pushes error
; code. The same size as INTERRUPT_HANDLER.
;
%macro INTERRUPT_HANDLER_WITH_CODE 1
        nop
        nop
        PUSH_VECTOR %1
        jmp     strict near AsmCommonExceptionHandler
%endmacro

;
; @brief The default host exception handlers.
;
global ASM_PFX(AsmDefaultExceptionHandlers)
ASM_PFX(AsmDefaultExceptionHandlers):
%assign i 0
%rep 256
%if (i == 8) || ((i >= 10) && (i <= 14)) || (i == 17) || (i == 21) || (i == 29) || (i == 30)
        INTERRUPT_HANDLER_WITH_CODE i
%else
        INTERRUPT_HANDLER i
%endif
%assign i i+1
%endrep

;
; @brief The common logic for the exception handlers.
;
AsmCommonExceptionHandler:
        PUSHAQ
        mov     rcx, rsp
        sub     rsp, 0x20
        call    ASM_PFX(HandleHostException)
        add     rsp, 0x20
        POPAQ

        ;
        ; Remove the error code and interrupt number.
        ;
        add     rsp, 0x10
        iretq
