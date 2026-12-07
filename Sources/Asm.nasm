;
;   @file Asm.nasm
;
;   @brief Cross platform NASM-written functions (EDK2 build).
;
;   @details This is the NASM port of Asm.asm used for the EDK2 build with any
;       tool chain (MSVC and GCC). The Windows build keeps using Asm.asm. Keep
;       both files in sync. All functions follow the Microsoft x64 calling
;       convention; their C declarations are annotated with MV_ASMAPI.
;
;   @author Satoshi Tanda
;
;   @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
;
    DEFAULT REL
    SECTION .text

%define VMX_OK                      0
%define VMX_ERROR_WITH_STATUS       1
%define VMX_ERROR_WITHOUT_STATUS    2
%define KTRAP_FRAME_SIZE            0x190
%define MACHINE_FRAME_SIZE          0x28

;
; Offsets within HYPERVISOR_CONTEXT. Keep in sync with Public.h.
;
%define HV_CTX_GUEST_VMCB_PA        0x38
%define HV_CTX_HOST_VMCB_PA         0x40

;
; Offsets within VMCB. Keep in sync with Svm.h.
;
%define VMCB_GUEST_RIP              (0x400 + 0x178)
%define VMCB_GUEST_RSP              (0x400 + 0x1d8)

;
;   @brief Saves all general purpose registers, except for RSP, to the stack.
;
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

;
;   @brief Loads all general purpose registers, except for RSP, from the stack.
;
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
;   @brief Saves volatile XMM registers. Subtracts RSP by 0x68.
;
%macro PUSH_XMM 0
        sub     rsp, 0x68
        movaps  [rsp +  0x0], xmm0
        movaps  [rsp + 0x10], xmm1
        movaps  [rsp + 0x20], xmm2
        movaps  [rsp + 0x30], xmm3
        movaps  [rsp + 0x40], xmm4
        movaps  [rsp + 0x50], xmm5
%endmacro

;
;   @brief Restores volatile XMM registers. Adds RSP by 0x68.
;
%macro POP_XMM 0
        movaps  xmm5, [rsp + 0x50]
        movaps  xmm4, [rsp + 0x40]
        movaps  xmm3, [rsp + 0x30]
        movaps  xmm2, [rsp + 0x20]
        movaps  xmm1, [rsp + 0x10]
        movaps  xmm0, [rsp +  0x0]
        add     rsp, 0x68
%endmacro

extern ASM_PFX(HandleVmExit)
extern ASM_PFX(HandleVmExitFailure)
extern ASM_PFX(HandleSvmExit)
extern ASM_PFX(HandleSvmExitFailure)

;
;   @brief The entry point for the hypervisor (Intel VT-x). See Asm.asm.
;
global ASM_PFX(AsmHypervisorEntryPoint)
ASM_PFX(AsmHypervisorEntryPoint):
        ;
        ; Allocate the (Windows specific) trap frame to keep the same stack
        ; layout as the Windows build. See INITIAL_HYPERVISOR_STACK.
        ;
        sub     rsp, KTRAP_FRAME_SIZE
        PUSHAQ
        PUSH_XMM

        ;
        ; BOOLEAN continueVm = HandleVmExit(stack);
        ;
        mov     rcx, rsp
        sub     rsp, 0x20
        call    ASM_PFX(HandleVmExit)
        add     rsp, 0x20

        POP_XMM

        test    al, al
        jz      .ExitVm

        POPAQ
        vmresume
        jmp     .VmxError

.ExitVm:
        ;
        ; Termination of the VM is requested. Executes VMXOFF and end
        ; virtualization. At this point, some registers have specific values:
        ;   RAX = Shared processor context
        ;   RCX = Guest RIP for the next instruction
        ;   RDX = Guest RSP
        ;   R8  = Guest RFLAGS
        ;
        POPAQ
        vmxoff
        jz      .VmxError
        jc      .VmxError

        push    r8
        popfq
        mov     rsp, rdx
        push    rcx
        ret

.VmxError:
        pushfq
        PUSHAQ
        mov     rcx, rsp
        sub     rsp, 0x20
        call    ASM_PFX(HandleVmExitFailure)
        jmp     $

;
;   @brief Starts the guest with AMD SVM and runs the VMRUN loop.
;
;   @details The guest starts at the end of this function (the Resume label),
;       with the current stack, as if this function just returned. The guest
;       RIP and RSP in the VMCB are set here, rather than captured by the C
;       caller, so that all non-volatile registers are restored when the guest
;       starts: the C caller may keep values in any non-volatile register across
;       this call, and those registers hold unrelated values in the VMRUN loop.
;
;       The loop is as follows:
;           RSP = HostRsp (the address of HYPERVISOR_CONTEXT)
;       Loop:
;           RAX = GuestVmcbPa
;           VMLOAD  ; FS, GS, TR, LDTR, KernelGsBase, STAR etc for the guest
;           VMRUN   ; run the guest until #VMEXIT
;           VMSAVE  ; save the guest state VMRUN/#VMEXIT does not swap
;           VMLOAD HostVmcbPa ; restore those states for the host
;           call HandleSvmExit
;           goto Loop
;
;       Note that RAX, RSP, RIP and RFLAGS of the guest are saved in the guest
;       VMCB, and the host RAX, RSP, RIP etc are restored from the host save
;       area on #VMEXIT, that is RAX = GuestVmcbPa and RSP = HostRsp.
;
;       This function returns, as the guest, when VMRUN succeeded or failed
;       (VMEXIT_INVALID), and the caller has to check which is the case.
;
;   @param[in] RCX - The host stack pointer, which points to HYPERVISOR_CONTEXT.
;
;   @param[in] RDX - The virtual address of the guest VMCB.
;
global ASM_PFX(AsmSvmLaunch)
ASM_PFX(AsmSvmLaunch):
        ;
        ; Save the non-volatile registers of the Microsoft x64 calling convention.
        ; RSP is 16 byte aligned after those pushes and the SUB.
        ;
        push    rbx
        push    rbp
        push    rdi
        push    rsi
        push    r12
        push    r13
        push    r14
        push    r15
        sub     rsp, 0xa8
        movups  [rsp +  0x0], xmm6
        movups  [rsp + 0x10], xmm7
        movups  [rsp + 0x20], xmm8
        movups  [rsp + 0x30], xmm9
        movups  [rsp + 0x40], xmm10
        movups  [rsp + 0x50], xmm11
        movups  [rsp + 0x60], xmm12
        movups  [rsp + 0x70], xmm13
        movups  [rsp + 0x80], xmm14
        movups  [rsp + 0x90], xmm15

        ;
        ; The guest starts at .Resume with the current RSP.
        ;
        mov     [rdx + VMCB_GUEST_RSP], rsp
        lea     rax, [.Resume]
        mov     [rdx + VMCB_GUEST_RIP], rax

        mov     rsp, rcx

.SvmLoop:
        mov     rax, [rsp + HV_CTX_GUEST_VMCB_PA]
        vmload
        vmrun
        vmsave
        mov     rax, [rsp + HV_CTX_HOST_VMCB_PA]
        vmload

        ;
        ; Save the guest general purpose registers (except RAX and RSP, which
        ; are in the VMCB. The RAX slot is filled by HandleSvmExit) and
        ; volatile XMM registers. The layout matches GUEST_REGISTERS.
        ;
        PUSHAQ
        PUSH_XMM

        ;
        ; BOOLEAN continueVm = HandleSvmExit(stack);
        ;
        mov     rcx, rsp
        sub     rsp, 0x20
        call    ASM_PFX(HandleSvmExit)
        add     rsp, 0x20

        POP_XMM

        test    al, al
        jz      .ExitVm

        POPAQ
        jmp     .SvmLoop

.ExitVm:
        ;
        ; Termination of the VM is requested. HandleSvmExit already disabled
        ; SVM (EFER.SVME=0) and set GIF. At this point, some registers have
        ; specific values:
        ;   RCX = Guest RIP for the next instruction
        ;   RDX = Guest RSP
        ;   R8  = Guest RFLAGS
        ;
        POPAQ
        push    r8
        popfq
        mov     rsp, rdx
        push    rcx
        ret

.Resume:
        ;
        ; The guest starts here. Restore the non-volatile registers and return
        ; to the caller.
        ;
        movups  xmm6,  [rsp +  0x0]
        movups  xmm7,  [rsp + 0x10]
        movups  xmm8,  [rsp + 0x20]
        movups  xmm9,  [rsp + 0x30]
        movups  xmm10, [rsp + 0x40]
        movups  xmm11, [rsp + 0x50]
        movups  xmm12, [rsp + 0x60]
        movups  xmm13, [rsp + 0x70]
        movups  xmm14, [rsp + 0x80]
        movups  xmm15, [rsp + 0x90]
        add     rsp, 0xa8
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rsi
        pop     rdi
        pop     rbp
        pop     rbx
        ret

;
;   @brief Invalidates translations derived from EPT
;
global ASM_PFX(AsmInvept)
ASM_PFX(AsmInvept):
        invept  rcx, [rdx]
        jz      .ErrorWithCode
        jc      .ErrorWithoutCode
        xor     rax, rax
        ret
.ErrorWithCode:
        mov     rax, VMX_ERROR_WITH_STATUS
        ret
.ErrorWithoutCode:
        mov     rax, VMX_ERROR_WITHOUT_STATUS
        ret

;
;   @brief Invalidates translations based on VPID
;
global ASM_PFX(AsmInvvpid)
ASM_PFX(AsmInvvpid):
        invvpid rcx, [rdx]
        jz      .ErrorWithCode
        jc      .ErrorWithoutCode
        xor     rax, rax
        ret
.ErrorWithCode:
        mov     rax, VMX_ERROR_WITH_STATUS
        ret
.ErrorWithoutCode:
        mov     rax, VMX_ERROR_WITHOUT_STATUS
        ret

;
;   @brief Reads the access rights byte of the segment.
;
global ASM_PFX(AsmLoadAccessRightsByte)
ASM_PFX(AsmLoadAccessRightsByte):
        lar     rax, rcx
        jz      .Success
        xor     rax, rax
.Success:
        ret

;
;   @brief Issues hypercall with VMCALL (Intel).
;
global ASM_PFX(AsmVmxCall)
ASM_PFX(AsmVmxCall):
        vmcall
        ret

;
;   @brief Issues hypercall with VMMCALL (AMD).
;
global ASM_PFX(AsmVmmCall)
ASM_PFX(AsmVmmCall):
        vmmcall
        ret

;
;   @brief Returns the return address from this function.
;
global ASM_PFX(AsmGetCurrentInstructionPointer)
ASM_PFX(AsmGetCurrentInstructionPointer):
        mov     rax, [rsp]
        ret

;
;   @brief Returns the current value of RSP.
;
global ASM_PFX(AsmGetCurrentStackPointer)
ASM_PFX(AsmGetCurrentStackPointer):
        mov     rax, rsp
        add     rax, 8
        ret

;
; @brief Executes WRMSR and recovers from #GP.
;
; @details UINT64 AsmWriteMsrSafe (UINT32 Msr, UINT64 Value). Returns 0 on
;     success and 1 when WRMSR caused #GP. HandleHostException resumes at
;     AsmWriteMsrSafeRecovery when #GP occurs at AsmWriteMsrSafeWrmsr.
;
global ASM_PFX(AsmWriteMsrSafe)
global ASM_PFX(AsmWriteMsrSafeWrmsr)
global ASM_PFX(AsmWriteMsrSafeRecovery)
ASM_PFX(AsmWriteMsrSafe):
        mov     eax, edx
        shr     rdx, 32
ASM_PFX(AsmWriteMsrSafeWrmsr):
        wrmsr
        xor     eax, eax
        ret
ASM_PFX(AsmWriteMsrSafeRecovery):
        mov     eax, 1
        ret
