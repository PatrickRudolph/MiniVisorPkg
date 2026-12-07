/*!
    @file HostSvm.c

    @brief Functions for #VMEXIT handling on AMD SVM.

    @details This is the AMD SVM counterpart of HostMain.c. The main differences
        from Intel VT-x that drive the design of this file are:

        - Guest RAX, RSP, RIP, RFLAGS and most of the other guest state live in
          the VMCB, which is ordinary memory. No VMREAD/VMWRITE is needed.

        - EFER.SVME must remain set in the guest EFER for VMRUN to succeed. The
          guest EFER is shadowed by intercepting RDMSR and WRMSR to EFER.

        - There is no wait-for-SIPI activity state. INIT is caught by setting
          VM_CR.R_INIT, which converts INIT into #SX (vector 30, error code 1),
          and intercepting #SX. The wait-for-SIPI state is emulated in software.
          As a SIPI sent to a processor that is not in the (real) wait-for-SIPI
          state is discarded, the SIPI vector is obtained on the sender side by
          intercepting writes to the interrupt command register (ICR): the
          x2APIC ICR via the MSR permission map, and the xAPIC ICR via NPT,
          write-protecting the xAPIC MMIO page and emulating the write.

        - With nested paging, the guest memory type is determined with G_PAT
          in the VMCB, while guest RDMSR and WRMSR of PAT access the host PAT.
          PAT is virtualized with G_PAT, and guest writes to MTRRs, which are
          shared with the host, are ignored.

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#include "HostSvm.h"
#include "HostVmcall.h"
#include "Public.h"
#include "Logger.h"
#include "Asm.h"
#include "Ia32Utils.h"
#include "MemoryAccess.h"
#include "Platform.h"
#include "GdbStub.h"

BOOLEAN g_MvSvmMode;

//
// The layout of hypervisor stack when the C-handler (HandleSvmExit) is executed.
// GuestRegisters are pushed in the assembler part (AsmSvmLaunch).
//
typedef struct _SVM_INITIAL_HYPERVISOR_STACK
{
    GUEST_REGISTERS GuestRegisters;
    HYPERVISOR_CONTEXT HypervisorContext;
} SVM_INITIAL_HYPERVISOR_STACK;

//
// APIC related constants.
//
#define APIC_REGISTER_ICR_LOW           0x300
#define APIC_REGISTER_ICR_HIGH          0x310
#define APIC_DELIVERY_MODE_INIT         5
#define APIC_DELIVERY_MODE_STARTUP      6
#define APIC_SHORTHAND_NONE             0
#define APIC_SHORTHAND_SELF             1
#define APIC_SHORTHAND_ALL_INCLUDING_SELF 2
#define APIC_SHORTHAND_ALL_EXCLUDING_SELF 3

//
// The segment attributes of the processor state after INIT. The same values as
// KVM uses.
//
#define SVM_ATTRIB_CODE_INIT            0x9a    // P, S, code, readable
#define SVM_ATTRIB_DATA_INIT            0x92    // P, S, data, writable
#define SVM_ATTRIB_LDT_INIT             0x82    // P, LDT
#define SVM_ATTRIB_TSS_INIT             0x83    // P, busy 16-bit TSS
#define SVM_ATTRIB_LONG_MODE            (1u << 9)
#define SVM_ATTRIB_DEFAULT_BIG          (1u << 10)

/*!
    @brief Returns the SVM shared context.
 */
static
SVM_SHARED_CONTEXT*
GetSvmContext (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    return GuestContext->Contexts->SvmContext;
}

/*!
    @brief Returns the SVM processor state of the current processor.
 */
static
SVM_PROCESSOR_STATE*
GetCurrentSvmProcessorState (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    return &GetSvmContext(GuestContext)->Processors[GuestContext->Contexts->ProcessorNumber];
}

/*!
    @brief Advances the guest's RIP to the address of the next instruction, using
        the next RIP saved by the processor (NRIPS).

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
SvmAdvanceGuestInstructionPointer (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    MV_ASSERT(GuestContext->Vmcb->ControlArea.NRip != 0);

    GuestContext->Vmcb->StateSaveArea.Rip = GuestContext->Vmcb->ControlArea.NRip;
    GuestContext->VmcsBasedRegisters.Rip = GuestContext->Vmcb->StateSaveArea.Rip;

    //
    // The emulated instruction completed. Any interrupt shadow (eg, by STI or
    // MOV SS) does not apply to the next instruction anymore.
    //
    GuestContext->Vmcb->ControlArea.InterruptShadow = 0;
}

/*!
    @brief Queues the exception to be injected on the next VMRUN.

    @param[in,out] Vmcb - The guest VMCB.

    @param[in] Vector - The vector of the exception.

    @param[in] DeliverErrorCode - TRUE when the exception has an error code.

    @param[in] ErrorCode - The error code.
 */
static
VOID
SvmInjectException (
    _Inout_ VMCB* Vmcb,
    _In_ EXCEPTION_VECTOR Vector,
    _In_ BOOLEAN DeliverErrorCode,
    _In_ UINT32 ErrorCode
    )
{
    Vmcb->ControlArea.EventInj = SVM_EVENT_INJECTION(Vector,
                                                     SVM_EVENT_TYPE_EXCEPTION,
                                                     DeliverErrorCode,
                                                     ErrorCode);
}

/*!
    @brief Requests to flush guest TLB entries on the next VMRUN.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
SvmFlushGuestTlb (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    GuestContext->Vmcb->ControlArea.TlbControl =
        (GetSvmContext(GuestContext)->FlushByAsid != FALSE) ?
            SVM_TLB_CONTROL_FLUSH_GUEST : SVM_TLB_CONTROL_FLUSH_ALL;
}

/*!
    @brief Returns the address of where the guest general purpose register that
        corresponds to the given index is stored.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] RegisterIndex - The register number as encoded in instructions.

    @return The address of where the guest general purpose register is stored.
 */
static
UINT64*
SvmSelectEffectiveRegister (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT32 RegisterIndex
    )
{
    GUEST_REGISTERS* registers;

    registers = GuestContext->StackBasedRegisters;
    switch (RegisterIndex)
    {
    case 0: return &registers->Rax;
    case 1: return &registers->Rcx;
    case 2: return &registers->Rdx;
    case 3: return &registers->Rbx;
    case 4: return &GuestContext->Vmcb->StateSaveArea.Rsp;
    case 5: return &registers->Rbp;
    case 6: return &registers->Rsi;
    case 7: return &registers->Rdi;
    case 8: return &registers->R8;
    case 9: return &registers->R9;
    case 10: return &registers->R10;
    case 11: return &registers->R11;
    case 12: return &registers->R12;
    case 13: return &registers->R13;
    case 14: return &registers->R14;
    case 15: return &registers->R15;
    default: MV_PANIC();
    }
}

/*!
    @brief Logs major fields of the guest VMCB for diagnostics.

    @param[in] Vmcb - The guest VMCB.
 */
static
VOID
DumpVmcb (
    _In_ CONST VMCB* Vmcb
    )
{
    CONST VMCB_CONTROL_AREA* control;
    CONST VMCB_STATE_SAVE_AREA* state;

    control = &Vmcb->ControlArea;
    state = &Vmcb->StateSaveArea;

    LOG_ERROR("ExitCode %016llx Info1 %016llx Info2 %016llx IntInfo %016llx",
              control->ExitCode, control->ExitInfo1, control->ExitInfo2, control->ExitIntInfo);
    LOG_ERROR("Intercepts CR %08x DR %08x EXC %08x MISC1 %08x MISC2 %08x",
              ((UINT32)control->InterceptCrWrite << 16) | control->InterceptCrRead,
              ((UINT32)control->InterceptDrWrite << 16) | control->InterceptDrRead,
              control->InterceptException, control->InterceptMisc1, control->InterceptMisc2);
    LOG_ERROR("ASID %08x NP %016llx NCR3 %016llx EventInj %016llx NRIP %016llx",
              control->GuestAsid, control->NpEnable, control->NCr3, control->EventInj, control->NRip);
    LOG_ERROR("RIP %016llx RSP %016llx RFLAGS %016llx RAX %016llx CPL %u",
              state->Rip, state->Rsp, state->Rflags, state->Rax, state->Cpl);
    LOG_ERROR("CR0 %016llx CR2 %016llx CR3 %016llx CR4 %016llx EFER %016llx",
              state->Cr0, state->Cr2, state->Cr3, state->Cr4, state->Efer);
    LOG_ERROR("CS %04x %04x %08x %016llx", state->Cs.Selector, state->Cs.Attrib, state->Cs.Limit, state->Cs.Base);
    LOG_ERROR("SS %04x %04x %08x %016llx", state->Ss.Selector, state->Ss.Attrib, state->Ss.Limit, state->Ss.Base);
    LOG_ERROR("DS %04x %04x %08x %016llx", state->Ds.Selector, state->Ds.Attrib, state->Ds.Limit, state->Ds.Base);
    LOG_ERROR("ES %04x %04x %08x %016llx", state->Es.Selector, state->Es.Attrib, state->Es.Limit, state->Es.Base);
    LOG_ERROR("FS %04x %04x %08x %016llx", state->Fs.Selector, state->Fs.Attrib, state->Fs.Limit, state->Fs.Base);
    LOG_ERROR("GS %04x %04x %08x %016llx", state->Gs.Selector, state->Gs.Attrib, state->Gs.Limit, state->Gs.Base);
    LOG_ERROR("TR %04x %04x %08x %016llx", state->Tr.Selector, state->Tr.Attrib, state->Tr.Limit, state->Tr.Base);
    LOG_ERROR("LDTR %04x %04x %08x %016llx", state->Ldtr.Selector, state->Ldtr.Attrib, state->Ldtr.Limit, state->Ldtr.Base);
    LOG_ERROR("GDTR %08x %016llx IDTR %08x %016llx",
              state->Gdtr.Limit, state->Gdtr.Base, state->Idtr.Limit, state->Idtr.Base);
    LOG_ERROR("DR6 %016llx DR7 %016llx GPAT %016llx", state->Dr6, state->Dr7, state->GPat);
}

_Use_decl_annotations_
UINT32
GetCurrentApicId (
    )
{
    int registers[4];
    IA32_APIC_BASE_REGISTER apicBase;

    //
    // In the x2APIC mode, the x2APIC ID register is the most reliable source.
    //
    apicBase.Flags = __readmsr(IA32_APIC_BASE);
    if (apicBase.EnableX2ApicMode != FALSE)
    {
        return (UINT32)__readmsr(IA32_X2APIC_APICID);
    }

    //
    // Otherwise, use the extended topology leaf if available (x2APIC ID), or
    // the initial APIC ID (xAPIC ID).
    //
    __cpuid(registers, CPUID_SIGNATURE);
    if ((UINT32)registers[0] >= CPUID_EXTENDED_TOPOLOGY)
    {
        __cpuidex(registers, CPUID_EXTENDED_TOPOLOGY, 0);
        if (registers[1] != 0)
        {
            return (UINT32)registers[3];
        }
    }

    __cpuid(registers, CPUID_VERSION_INFORMATION);
    return ((UINT32)registers[1] >> 24);
}

_Use_decl_annotations_
VOID
UpdateMsrPermissionMap (
    SVM_MSR_PERMISSION_MAP* PermissionMap,
    IA32_MSR_ADDRESS Msr,
    OPERATION_TYPE InterOperation,
    BOOLEAN Intercept
    )
{
    UINT8* range;
    UINT32 bitPosition;

    //
    // Each MSR is represented with two bits: the lower bit for read, and the
    // higher bit for write.
    // See: 15.11 MSR Intercepts
    //
    if (Msr <= 0x1fff)
    {
        range = PermissionMap->Range0;
    }
    else if ((Msr >= 0xc0000000) && (Msr <= 0xc0001fff))
    {
        range = PermissionMap->Range1;
    }
    else if ((Msr >= 0xc0010000) && (Msr <= 0xc0011fff))
    {
        range = PermissionMap->Range2;
    }
    else
    {
        MV_ASSERT(FALSE);
        return;
    }

    bitPosition = ((Msr & 0x1fff) * 2) + ((InterOperation == OperationRead) ? 0 : 1);
    if (Intercept != FALSE)
    {
        SetFlag(range[bitPosition / CHAR_BIT], (1u << (bitPosition % CHAR_BIT)));
    }
    else
    {
        ClearFlag(range[bitPosition / CHAR_BIT], (1u << (bitPosition % CHAR_BIT)));
    }
}

_Use_decl_annotations_
BOOLEAN
IsMtrrMsr (
    IA32_MSR_ADDRESS Msr
    )
{
    return (((Msr >= IA32_MTRR_PHYSBASE0) && (Msr <= IA32_MTRR_PHYSBASE0 + 0x1f)) ||
            (Msr == IA32_MTRR_FIX64K_00000) ||
            (Msr == IA32_MTRR_FIX16K_80000) ||
            (Msr == IA32_MTRR_FIX16K_80000 + 1) ||
            ((Msr >= 0x268) && (Msr <= IA32_MTRR_FIX4K_F8000)) ||
            (Msr == SVM_MSR_MTRR_DEF_TYPE));
}

/*!
    @brief Processes a write to the interrupt command register for the purpose
        of the INIT-SIPI-SIPI emulation.

    @details This function updates the emulated wait-for-SIPI state of target
        processors that are virtualized by MiniVisor. The caller still performs
        the actual write to the ICR, so that processors that are not virtualized
        (yet) receive INIT and SIPI as usual. For virtualized processors, INIT
        is converted into #SX and the physical SIPI is discarded by the
        processor.

    @param[in] GuestContext - The pointer to the guest context.

    @param[in] IcrLow - The lower 32bits of the ICR value to write.

    @param[in] Destination - The destination field of the ICR. 8 bits in the
        xAPIC mode and 32 bits in the x2APIC mode.

    @param[in] X2ApicMode - TRUE if the write is done in the x2APIC mode.
 */
static
VOID
ProcessIcrWrite (
    _In_ CONST GUEST_CONTEXT* GuestContext,
    _In_ UINT32 IcrLow,
    _In_ UINT32 Destination,
    _In_ BOOLEAN X2ApicMode
    )
{
    static BOOLEAN loggedLogicalMode;
    SVM_SHARED_CONTEXT* svmContext;
    UINT32 deliveryMode;
    UINT32 shorthand;
    BOOLEAN logicalMode;
    UINT32 vector;
    UINT32 broadcastId;
    UINT32 currentProcessor;

    deliveryMode = (IcrLow >> 8) & 0x7;
    if ((deliveryMode != APIC_DELIVERY_MODE_INIT) &&
        (deliveryMode != APIC_DELIVERY_MODE_STARTUP))
    {
        return;
    }

    //
    // Ignore the INIT level de-assert message (level=0, trigger mode=level).
    //
    if ((deliveryMode == APIC_DELIVERY_MODE_INIT) &&
        !BooleanFlagOn(IcrLow, (1u << 14)) &&
        BooleanFlagOn(IcrLow, (1u << 15)))
    {
        return;
    }

    vector = (IcrLow & 0xff);
    logicalMode = BooleanFlagOn(IcrLow, (1u << 11));
    shorthand = (IcrLow >> 18) & 0x3;
    broadcastId = (X2ApicMode != FALSE) ? MAXUINT32 : 0xff;
    currentProcessor = GuestContext->Contexts->ProcessorNumber;
    svmContext = GetSvmContext(GuestContext);

    if ((shorthand == APIC_SHORTHAND_NONE) &&
        (logicalMode != FALSE) &&
        (Destination != broadcastId))
    {
        //
        // The logical destination mode is not supported. Operating systems and
        // EDK2 use the physical destination mode or shorthands for INIT-SIPI.
        //
        if (loggedLogicalMode == FALSE)
        {
            loggedLogicalMode = TRUE;
            LOG_WARNING("INIT/SIPI with the logical destination mode is not supported");
        }
        return;
    }

    for (UINT32 i = 0; i < svmContext->NumberOfProcessors; ++i)
    {
        SVM_PROCESSOR_STATE* target;
        BOOLEAN matched;

        target = &svmContext->Processors[i];

        //
        // INIT and SIPI to the current processor are not supported.
        //
        if ((target->Virtualized == FALSE) || (i == currentProcessor))
        {
            continue;
        }

        switch (shorthand)
        {
        case APIC_SHORTHAND_NONE:
            matched = ((Destination == broadcastId) || (target->ApicId == Destination));
            break;
        case APIC_SHORTHAND_ALL_INCLUDING_SELF:
        case APIC_SHORTHAND_ALL_EXCLUDING_SELF:
            matched = TRUE;
            break;
        case APIC_SHORTHAND_SELF:
        default:
            matched = FALSE;
            break;
        }
        if (matched == FALSE)
        {
            continue;
        }

        if (deliveryMode == APIC_DELIVERY_MODE_INIT)
        {
            //
            // INIT moves the processor into the wait-for-SIPI state. Any
            // previously delivered but unconsumed SIPI is discarded. The target
            // will receive #SX shortly.
            //
            target->SipiState = SVM_SIPI_STATE_WAITING;
        }
        else
        {
            //
            // SIPI is effective only in the wait-for-SIPI state.
            //
            (VOID)MV_INTERLOCKED_COMPARE_EXCHANGE(&target->SipiState,
                                                  SVM_SIPI_STATE_DELIVERED | vector,
                                                  SVM_SIPI_STATE_WAITING);
        }
    }
}

_Use_decl_annotations_
BOOLEAN
IsSvmTracedMsrWrite (
    IA32_MSR_ADDRESS Msr
    )
{
    switch (Msr)
    {
    case 0x00000048:    // SPEC_CTRL (V_SPEC_CTRL in the VMCB, and noisy)
    case 0x00000049:    // PRED_CMD (noisy)
    case 0x00000174:    // SYSENTER_CS
    case 0x00000175:    // SYSENTER_ESP
    case 0x00000176:    // SYSENTER_EIP
    case 0x000001D9:    // DEBUGCTL
    case 0xC0000080:    // EFER
    case 0xC0000081:    // STAR
    case 0xC0000082:    // LSTAR
    case 0xC0000083:    // CSTAR
    case 0xC0000084:    // SFMASK
    case 0xC0000100:    // FS_BASE
    case 0xC0000101:    // GS_BASE
    case 0xC0000102:    // KERNEL_GS_BASE
        return FALSE;
    default:
        break;
    }
    if ((Msr >= 0x800) && (Msr <= 0x8ff))
    {
        return FALSE;   // x2APIC; ICR and EOI are intercepted separately
    }
    return TRUE;
}

#define SVM_TRACE_MAX_MSR_LOGS      400
static UINT32 g_SvmTraceMsrLogCount[64];

/*!
    @brief Logs an MSR access for the trace, limited per processor.
 */
static
VOID
SvmTraceMsr (
    _In_ CONST GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* Kind,
    _In_ IA32_MSR_ADDRESS Msr,
    _In_ UINT64 Value
    )
{
    UINT32 cpu;

    cpu = GuestContext->Contexts->ProcessorNumber;
    if ((cpu >= RTL_NUMBER_OF(g_SvmTraceMsrLogCount)) ||
        (g_SvmTraceMsrLogCount[cpu]++ >= SVM_TRACE_MAX_MSR_LOGS))
    {
        return;
    }
    LOG_INFO("%a%u %x=%llx rip=%llx", Kind, cpu, (UINT32)Msr, Value, GuestContext->Vmcb->StateSaveArea.Rip);
}

/*!
    @brief Loads the microcode patch the guest asked to load.

    @details The guest writes the linear address of the patch to the patch
        loader MSR. The processor interprets the address in the current address
        space, which is the host's when the WRMSR is executed here. Copy the
        patch into a host buffer and load it from there. The patch size is not
        known, so copy up to the size of the buffer, stopping at the first page
        that is not readable. The processor verifies the AMD signature of the
        patch.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] GuestAddress - The guest linear address of the patch.
 */
static
VOID
SvmLoadMicrocode (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestAddress
    )
{
    SVM_SHARED_CONTEXT* svmContext;
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
    UINT64 bufferSize;
    UINT64 copied;
    UINT64 levelBefore;
    UINT64 levelAfter;
    BOOLEAN paging;

    svmContext = GetSvmContext(GuestContext);
    if (svmContext->MicrocodeBuffer == NULL)
    {
        LOG_WARNING("No microcode buffer. Ignoring patch at %016llx", GuestAddress);
        return;
    }

    bufferSize = (UINT64)SVM_MICROCODE_BUFFER_PAGES * PAGE_SIZE;
    paging = BooleanFlagOn(GuestContext->Vmcb->StateSaveArea.Cr0, CR0_PAGING_ENABLE_FLAG);

    LOG_INFO("Microcode on processor %u: request for patch at %016llx, CPL %u, CR3 %llx",
             GuestContext->Contexts->ProcessorNumber,
             GuestAddress,
             GuestContext->Vmcb->StateSaveArea.Cpl,
             GuestContext->Vmcb->StateSaveArea.Cr3);

    while (MV_INTERLOCKED_COMPARE_EXCHANGE(&svmContext->MicrocodeLock, 1, 0) != 0)
    {
        MV_YIELD_PROCESSOR();
    }

    for (copied = 0; copied < bufferSize; )
    {
        UINT64 address;
        UINT64 chunk;

        address = GuestAddress + copied;
        chunk = MV_MIN(bufferSize - copied, PAGE_SIZE - (address & PAGE_MASK));
        if (paging == FALSE)
        {
            RtlCopyMemory(svmContext->MicrocodeBuffer + copied, GetVirtualAddress(address), chunk);
        }
        else if (ReadGuestVirtualAddress(GuestContext->Contexts->MemoryAccessContext,
                                         TRUE,
                                         address,
                                         svmContext->MicrocodeBuffer + copied,
                                         chunk,
                                         &errorInfo) == FALSE)
        {
            break;
        }
        copied += chunk;
    }

    levelBefore = __readmsr(SVM_MSR_PATCH_LEVEL);
    LOG_INFO("Microcode on processor %u: %llu bytes copied, level %08llx, header %016llx %016llx, loading",
             GuestContext->Contexts->ProcessorNumber,
             copied,
             levelBefore,
             ((UINT64*)svmContext->MicrocodeBuffer)[0],
             ((UINT64*)svmContext->MicrocodeBuffer)[1]);
    if (copied != 0)
    {
        RtlZeroMemory(svmContext->MicrocodeBuffer + copied, bufferSize - copied);
        __writemsr(SVM_MSR_PATCH_LOADER, (UINT64)svmContext->MicrocodeBuffer);
    }
    levelAfter = __readmsr(SVM_MSR_PATCH_LEVEL);

    (VOID)MV_INTERLOCKED_COMPARE_EXCHANGE(&svmContext->MicrocodeLock, 0, 1);

    LOG_INFO("Microcode on processor %u: patch at %016llx (%llu bytes readable), "
             "patch level %08llx -> %08llx",
             GuestContext->Contexts->ProcessorNumber,
             GuestAddress,
             copied,
             levelBefore,
             levelAfter);
}

/*!
    @brief Handles #VMEXIT due to execution of the RDMSR and WRMSR instructions.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmMsrAccess (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    VMCB* vmcb;
    IA32_MSR_ADDRESS msr;
    UINT64 value;
    UINT64 newEfer;

    vmcb = GuestContext->Vmcb;
    msr = (IA32_MSR_ADDRESS)GuestContext->StackBasedRegisters->Rcx;

    //
    // "EXITINFO1 is set to 0 for RDMSR and 1 for WRMSR."
    // See: 15.11 MSR Intercepts
    //
    if (vmcb->ControlArea.ExitInfo1 == 0)
    {
        switch (msr)
        {
        case SVM_MSR_EFER:
            //
            // Hide EFER.SVME, which is always set in the actual guest EFER.
            //
            value = vmcb->StateSaveArea.Efer & ~SVM_EFER_SVME;
            break;

        case SVM_MSR_VM_CR:
            //
            // Report that SVM is disabled and locked, consistent with CPUID
            // that does not report SVM.
            //
            value = __readmsr(SVM_MSR_VM_CR);
            value &= ~SVM_VM_CR_R_INIT;
            value |= (SVM_VM_CR_SVMDIS | SVM_VM_CR_LOCK);
            break;

        case SVM_MSR_VM_HSAVE_PA:
            value = 0;
            break;

        case IA32_PAT:
            value = vmcb->StateSaveArea.GPat;
            break;

        case SVM_MSR_PATCH_LEVEL:
            //
            // Report the greatest patch level. With the real patch level,
            // Windows hangs on Birman+ (Strix) under MiniVisor. Patches the
            // guest still loads are loaded by SvmLoadMicrocode.
            //
            value = MAXUINT32;
            SvmTraceMsr(GuestContext, "RD", msr, __readmsr(msr));
            break;

        default:
            value = __readmsr(msr);
            break;
        }

        GuestContext->StackBasedRegisters->Rax = value & MAXUINT32;
        GuestContext->StackBasedRegisters->Rdx = (value >> 32) & MAXUINT32;
    }
    else
    {
        value = (GuestContext->StackBasedRegisters->Rax & MAXUINT32) |
                ((GuestContext->StackBasedRegisters->Rdx & MAXUINT32) << 32);

        if ((msr != SVM_MSR_X2APIC_EOI) && (msr != SVM_MSR_X2APIC_ICR))
        {
            SvmTraceMsr(GuestContext, "WR", msr, value);
        }

        switch (msr)
        {
        case SVM_MSR_EFER:
            //
            // Keep SVME set and LMA unchanged (LMA is read-only and reflects
            // CR0.PG & EFER.LME, which the processor updates by itself). The
            // change takes effect on VMRUN.
            //
            newEfer = (value & ~(SVM_EFER_LMA | SVM_EFER_SVME)) |
                      (vmcb->StateSaveArea.Efer & SVM_EFER_LMA) |
                      SVM_EFER_SVME;
            if (((newEfer ^ vmcb->StateSaveArea.Efer) & SVM_EFER_NXE) != 0)
            {
                SvmFlushGuestTlb(GuestContext);
            }
            vmcb->StateSaveArea.Efer = newEfer;
            break;

        case SVM_MSR_VM_CR:
        case SVM_MSR_VM_HSAVE_PA:
            //
            // Ignore. SVM is reported as unavailable.
            //
            break;

        case SVM_MSR_PATCH_LOADER:
            SvmLoadMicrocode(GuestContext, value);
            break;

        case SVM_MSR_X2APIC_ICR:
            ProcessIcrWrite(GuestContext, (UINT32)value, (UINT32)(value >> 32), TRUE);
            __writemsr(msr, value);
            break;

        case IA32_PAT:
            //
            // With nested paging, the guest memory type is determined with
            // G_PAT. The change takes effect on VMRUN. Flush the TLB as
            // translations cache the memory type.
            //
            vmcb->StateSaveArea.GPat = value;
            SvmFlushGuestTlb(GuestContext);
            break;

        default:
            if (IsMtrrMsr(msr) != FALSE)
            {
                //
                // Ignore. The MTRRs are shared with the host and are already
                // configured by firmware consistently across processors. Linux
                // disables and rewrites MTRRs on all processors at once while
                // bringing up APs (cache_aps_init). Letting it change the
                // physical MTRRs under nested paging resulted in random memory
                // corruption on Birman+ (Strix), such as lost per-CPU updates.
                //
                break;
            }
            if (AsmWriteMsrSafe(msr, value) != 0)
            {
                //
                // The write faulted on the physical processor. Deliver #GP to
                // the guest as if the write had been executed by it.
                //
                LOG_INFO("WRMSR %x=%llx caused #GP, injecting", (UINT32)msr, value);
                SvmInjectException(vmcb, GeneralProtection, TRUE, 0);
                return;
            }
            break;
        }
    }

    SvmAdvanceGuestInstructionPointer(GuestContext);
}

/*!
    @brief Handles #VMEXIT due to execution of the CPUID instruction.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmCpuid (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    int registers[4];
    int leaf, subLeaf;

    leaf = (int)GuestContext->StackBasedRegisters->Rax;
    subLeaf = (int)GuestContext->StackBasedRegisters->Rcx;
    __cpuidex(registers, leaf, subLeaf);

    switch ((UINT32)leaf)
    {
    case CPUID_SVM_EXTENDED_FEATURES:
        //
        // Do not indicate SVM is available, as MiniVisor does not support
        // nesting.
        //
        ClearFlag(registers[2], CPUID_SVM_EXTENDED_FEATURES_ECX_SVM);
        break;

    case CPUID_SVM_FEATURES:
        registers[0] = registers[1] = registers[2] = registers[3] = 0;
        break;

    case CPUID_HV_VENDOR_AND_MAX_FUNCTIONS:
        registers[0] = CPUID_HV_MAX;
        registers[1] = 'iniM';  // "MiniVisor   "
        registers[2] = 'osiV';
        registers[3] = '   r';
        break;

    case CPUID_HV_INTERFACE:
        //
        // Not "Hv#1". See HandleCpuid in HostMain.c.
        //
        registers[0] = 0;
        break;

    default:
        break;
    }

    GuestContext->StackBasedRegisters->Rax = (UINT32)registers[0];
    GuestContext->StackBasedRegisters->Rbx = (UINT32)registers[1];
    GuestContext->StackBasedRegisters->Rcx = (UINT32)registers[2];
    GuestContext->StackBasedRegisters->Rdx = (UINT32)registers[3];

    SvmAdvanceGuestInstructionPointer(GuestContext);
}

/*!
    @brief Handles #VMEXIT due to execution of the VMMCALL instruction.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmVmmcall (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    UINT64 hypercallNumber;

    hypercallNumber = GuestContext->StackBasedRegisters->Rcx;

    if ((hypercallNumber >> 32) != MV_VMCALL_SIGNATURE_MASK)
    {
        //
        // Not for us. Forward to the underlying Hyper-V if present, or inject
        // #UD.
        //
        if (IsHypervisorPresent("Microsoft Hv") != FALSE)
        {
            GuestContext->StackBasedRegisters->Rax = AsmVmmCall(
                                        GuestContext->StackBasedRegisters->Rcx,
                                        GuestContext->StackBasedRegisters->Rdx,
                                        GuestContext->StackBasedRegisters->R8,
                                        GuestContext->StackBasedRegisters->R9);
            SvmAdvanceGuestInstructionPointer(GuestContext);
        }
        else
        {
            SvmInjectException(GuestContext->Vmcb, InvalidOpcode, FALSE, 0);
        }
        return;
    }

    if ((hypercallNumber <= MV_VMCALL_INVALID_MIN) ||
        (hypercallNumber >= MV_VMCALL_INVALID_MAX))
    {
        SvmInjectException(GuestContext->Vmcb, InvalidOpcode, FALSE, 0);
        return;
    }

    k_VmcallHandlers[hypercallNumber & MAXUINT32](GuestContext);
    if (GuestContext->ContinueVm != FALSE)
    {
        SvmAdvanceGuestInstructionPointer(GuestContext);
    }
}

/*!
    @brief Restores the guest state onto the processor and disables SVM.

    @details After this function, the caller must return FALSE from
        HandleSvmExit so that AsmSvmLaunch transfers execution to the guest
        context without VMRUN, using the values set in RCX, RDX and R8.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] GuestRip - The guest RIP to continue execution at.
 */
static
VOID
TerminateSvm (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestRip
    )
{
    VMCB* vmcb;
    SVM_SHARED_CONTEXT* svmContext;
    GDTR gdtr;
    IDTR idtr;

    vmcb = GuestContext->Vmcb;
    svmContext = GetSvmContext(GuestContext);

    GetCurrentSvmProcessorState(GuestContext)->Virtualized = FALSE;

    //
    // Load the guest descriptor tables, CR3 (the host may use different ones,
    // eg, on EFI) and other states that are not automatically restored as we
    // do not execute VMRUN.
    //
    gdtr.BaseAddress = vmcb->StateSaveArea.Gdtr.Base;
    gdtr.Limit = (UINT16)vmcb->StateSaveArea.Gdtr.Limit;
    _lgdt(&gdtr);

    idtr.BaseAddress = vmcb->StateSaveArea.Idtr.Base;
    idtr.Limit = (UINT16)vmcb->StateSaveArea.Idtr.Limit;
    __lidt(&idtr);

    __writecr3(vmcb->StateSaveArea.Cr3);
    __writecr2(vmcb->StateSaveArea.Cr2);
    __writedr(7, vmcb->StateSaveArea.Dr7);
    __writedr(6, vmcb->StateSaveArea.Dr6);
    __writemsr(IA32_PAT, vmcb->StateSaveArea.GPat);

    //
    // Load FS, GS, TR, LDTR, KernelGsBase, STAR, LSTAR, CSTAR, SFMASK and
    // SYSENTER MSRs of the guest.
    //
    __svm_vmload(GuestContext->Contexts->GuestVmcbPa);

    //
    // Set GIF (#VMEXIT cleared it), then disable SVM. STGI requires EFER.SVME.
    //
    __svm_stgi();
    __writemsr(SVM_MSR_EFER, vmcb->StateSaveArea.Efer & ~SVM_EFER_SVME);
    __writemsr(SVM_MSR_VM_HSAVE_PA, 0);
    __writemsr(SVM_MSR_VM_CR, svmContext->OriginalVmCr);

    //
    // Pass the values needed to resume the guest context in the volatile
    // registers. See AsmSvmLaunch.
    //  RCX = The address to continue execution.
    //  RDX = The RSP value to be restored.
    //  R8  = The RFLAGS value to be restored.
    //
    GuestContext->StackBasedRegisters->Rcx = GuestRip;
    GuestContext->StackBasedRegisters->Rdx = vmcb->StateSaveArea.Rsp;
    GuestContext->StackBasedRegisters->R8 = vmcb->StateSaveArea.Rflags;
    GuestContext->ContinueVm = FALSE;
}

_Use_decl_annotations_
VOID
HandleSvmVmcallUninstall (
    GUEST_CONTEXT* GuestContext
    )
{
    //
    // This hypercall is not allowed for ring 3.
    //
    if (GuestContext->Vmcb->StateSaveArea.Cpl != 0)
    {
        GuestContext->StackBasedRegisters->Rax = (UINT64)MV_STATUS_ACCESS_DENIED;
        return;
    }

    TerminateSvm(GuestContext, GuestContext->Vmcb->ControlArea.NRip);

    //
    // RAX = The address of the shared processor context. This is used as a
    // return value of the AsmVmmCall function.
    //
    GuestContext->StackBasedRegisters->Rax =
                    (UINT64)GuestContext->Contexts->SharedProcessorContext;
}

/*!
    @brief Initializes the guest state to the state after INIT.

    @details See: Table 14-1. Initial Processor State

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
ResetGuestToInitState (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    VMCB* vmcb;
    VMCB_STATE_SAVE_AREA* state;
    GUEST_REGISTERS* registers;
    int cpuInfo[4];

    vmcb = GuestContext->Vmcb;
    state = &vmcb->StateSaveArea;
    registers = GuestContext->StackBasedRegisters;

    state->Cs.Selector = 0xf000;
    state->Cs.Base = 0xffff0000;
    state->Cs.Limit = 0xffff;
    state->Cs.Attrib = SVM_ATTRIB_CODE_INIT;

    state->Ds.Selector = state->Es.Selector = state->Fs.Selector = state->Gs.Selector = state->Ss.Selector = 0;
    state->Ds.Base = state->Es.Base = state->Fs.Base = state->Gs.Base = state->Ss.Base = 0;
    state->Ds.Limit = state->Es.Limit = state->Fs.Limit = state->Gs.Limit = state->Ss.Limit = 0xffff;
    state->Ds.Attrib = state->Es.Attrib = state->Fs.Attrib = state->Gs.Attrib = state->Ss.Attrib = SVM_ATTRIB_DATA_INIT;

    state->Gdtr.Selector = state->Idtr.Selector = 0;
    state->Gdtr.Attrib = state->Idtr.Attrib = 0;
    state->Gdtr.Base = state->Idtr.Base = 0;
    state->Gdtr.Limit = state->Idtr.Limit = 0xffff;

    state->Ldtr.Selector = 0;
    state->Ldtr.Base = 0;
    state->Ldtr.Limit = 0xffff;
    state->Ldtr.Attrib = SVM_ATTRIB_LDT_INIT;

    state->Tr.Selector = 0;
    state->Tr.Base = 0;
    state->Tr.Limit = 0xffff;
    state->Tr.Attrib = SVM_ATTRIB_TSS_INIT;

    state->Cpl = 0;
    state->Efer = SVM_EFER_SVME;
    state->Cr0 = CR0_EXTENSION_TYPE_FLAG | CR0_NOT_WRITE_THROUGH_FLAG | CR0_CACHE_DISABLE_FLAG;
    state->Cr2 = 0;
    state->Cr3 = 0;
    state->Cr4 = 0;
    state->Dr6 = 0xffff0ff0;
    state->Dr7 = 0x400;
    state->Rflags = RFLAGS_READ_AS_1_FLAG;
    state->Rip = 0xfff0;
    state->Rsp = 0;
    state->Star = state->LStar = state->CStar = state->SfMask = state->KernelGsBase = 0;
    state->SysenterCs = state->SysenterEsp = state->SysenterEip = 0;
    state->GPat = 0x0007040600070406ull;
    state->DbgCtl = 0;

    __writedr(0, 0);
    __writedr(1, 0);
    __writedr(2, 0);
    __writedr(3, 0);

    //
    // EDX holds the processor signature (family, model and stepping) as
    // CPUID Fn0000_0001_EAX.
    //
    __cpuid(cpuInfo, CPUID_VERSION_INFORMATION);
    registers->Rax = 0;
    registers->Rdx = (UINT32)cpuInfo[0];
    registers->Rbx = registers->Rcx = registers->Rsi = registers->Rdi = registers->Rbp = 0;
    registers->R8 = registers->R9 = registers->R10 = registers->R11 = 0;
    registers->R12 = registers->R13 = registers->R14 = registers->R15 = 0;

    vmcb->ControlArea.EventInj = 0;
    vmcb->ControlArea.InterruptShadow = 0;
    SvmFlushGuestTlb(GuestContext);
}

/*!
    @brief Handles the INIT signal, either delivered as #SX (VM_CR.R_INIT) or as
        #VMEXIT(INIT).

    @details This function emulates the effects of INIT and the wait-for-SIPI
        state, then the effects of SIPI. This function blocks until SIPI is sent
        to this processor.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmInitSignal (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    SVM_PROCESSOR_STATE* processorState;
    UINT32 sipiState;
    UINT32 vector;

    processorState = GetCurrentSvmProcessorState(GuestContext);

    ResetGuestToInitState(GuestContext);

    //
    // Enter the wait-for-SIPI state unless the sender already did on our behalf
    // or SIPI has already been delivered.
    //
    (VOID)MV_INTERLOCKED_COMPARE_EXCHANGE(&processorState->SipiState,
                                          SVM_SIPI_STATE_WAITING,
                                          SVM_SIPI_STATE_RUNNING);

    //
    // Wait for SIPI.
    //
    for (;;)
    {
        sipiState = processorState->SipiState;
        if (BooleanFlagOn(sipiState, SVM_SIPI_STATE_DELIVERED))
        {
            break;
        }

        MV_YIELD_PROCESSOR();

#if defined(MV_PLATFORM_EFI)
        //
        // Briefly set GIF so that pending INIT (eg, from INIT broadcast that
        // repeats INIT to the waiting processor) is consumed now instead of
        // right after VMRUN. With VM_CR.R_INIT set, it is delivered as #SX to
        // the host IDT, which discards it (see HandleHostException). NMI is
        // discarded as well, as the wait-for-SIPI state would block it.
        // External interrupts are blocked by RFLAGS.IF=0.
        //
        __svm_stgi();
        __svm_clgi();
#endif
    }

    vector = (sipiState & 0xff);
    processorState->SipiState = SVM_SIPI_STATE_RUNNING;

    //
    // "At the end of the boot-strap procedure, the BSP sets ... broadcasts a
    //  SIPI message to all the APs in the system. Here, the SIPI message contains
    //  a vector to the BIOS AP initialization code (at 000VV000H, where VV is the
    //  vector contained in the SIPI message)."
    //
    GuestContext->Vmcb->StateSaveArea.Cs.Selector = (UINT16)(vector << 8);
    GuestContext->Vmcb->StateSaveArea.Cs.Base = ((UINT64)vector << 12);
    GuestContext->Vmcb->StateSaveArea.Rip = 0;
}

/*!
    @brief Handles #VMEXIT due to #SX.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmSecurityException (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    //
    // #SX with the error code 1 is a redirected INIT. Otherwise, re-inject it.
    //
    if (GuestContext->Vmcb->ControlArea.ExitInfo1 == SVM_SX_ERROR_CODE_INIT)
    {
        HandleSvmInitSignal(GuestContext);
    }
    else
    {
        SvmInjectException(GuestContext->Vmcb,
                           (EXCEPTION_VECTOR)30,
                           TRUE,
                           (UINT32)GuestContext->Vmcb->ControlArea.ExitInfo1);
    }
}

/*!
    @brief Decodes the instruction that wrote to the memory.

    @details Supports MOV r/m8, r8 (88 /r), MOV r/m, r (89 /r), MOV r/m8, imm8
        (C6 /0), MOV r/m, imm (C7 /0) and XCHG r/m, r (87 /r), which are the
        forms used to write APIC registers and PCI config space.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] Bytes - The instruction bytes.

    @param[in] ByteCount - The number of valid bytes in Bytes.

    @param[out] InstructionLength - The length of the instruction.

    @param[out] Value - The value written to the memory.

    @param[out] OperandSize - The size of the write in bytes (1, 2, 4 or 8).

    @param[out] XchgRegister - The pointer to the register to receive the
        original value of the memory for XCHG. NULL for MOV.

    @return TRUE when the instruction is decoded.
 */
static
_Must_inspect_result_
BOOLEAN
DecodeMemoryWrite (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_reads_bytes_(ByteCount) CONST UINT8* Bytes,
    _In_ UINT32 ByteCount,
    _Out_ UINT32* InstructionLength,
    _Out_ UINT64* Value,
    _Out_ UINT32* OperandSize,
    _Out_ UINT64** XchgRegister
    )
{
    CONST VMCB_STATE_SAVE_AREA* state;
    UINT32 size;
    BOOLEAN longMode;
    BOOLEAN operandSize16, addressSize16;
    UINT32 i;
    UINT8 rex, opcode, modRm, mod, reg, rm;

    *InstructionLength = 0;
    *Value = 0;
    *OperandSize = 0;
    *XchgRegister = NULL;

    state = &GuestContext->Vmcb->StateSaveArea;
    longMode = (BooleanFlagOn(state->Efer, SVM_EFER_LMA) &&
                BooleanFlagOn(state->Cs.Attrib, SVM_ATTRIB_LONG_MODE));
    if (longMode != FALSE)
    {
        operandSize16 = FALSE;
        addressSize16 = FALSE;
    }
    else
    {
        operandSize16 = !BooleanFlagOn(state->Cs.Attrib, SVM_ATTRIB_DEFAULT_BIG);
        addressSize16 = operandSize16;
    }

    //
    // Legacy prefixes.
    //
    for (i = 0; i < ByteCount; ++i)
    {
        UINT8 prefix = Bytes[i];

        if (prefix == 0x66)
        {
            operandSize16 = !operandSize16;
        }
        else if (prefix == 0x67)
        {
            //
            // In the long mode, 67h selects the 32bit addressing, which does
            // not change the length of ModR/M encoding.
            //
            if (longMode == FALSE)
            {
                addressSize16 = !addressSize16;
            }
        }
        else if ((prefix == 0x26) || (prefix == 0x2e) || (prefix == 0x36) ||
                 (prefix == 0x3e) || (prefix == 0x64) || (prefix == 0x65) ||
                 (prefix == 0xf0) || (prefix == 0xf2) || (prefix == 0xf3))
        {
            NOTHING;
        }
        else
        {
            break;
        }
    }

    //
    // REX prefix.
    //
    rex = 0;
    if ((longMode != FALSE) && (i < ByteCount) && ((Bytes[i] & 0xf0) == 0x40))
    {
        rex = Bytes[i++];
    }
    if (BooleanFlagOn(rex, 0x8))
    {
        operandSize16 = FALSE;
    }

    if ((i + 2) > ByteCount)
    {
        return FALSE;
    }
    opcode = Bytes[i++];
    modRm = Bytes[i++];
    mod = (modRm >> 6) & 0x3;
    reg = (modRm >> 3) & 0x7;
    rm = modRm & 0x7;

    if (((opcode != 0x88) && (opcode != 0x89) && (opcode != 0xc6) &&
         (opcode != 0xc7) && (opcode != 0x87)) ||
        (mod == 3) ||
        (((opcode == 0xc6) || (opcode == 0xc7)) && (reg != 0)))
    {
        return FALSE;
    }

    if ((opcode == 0x88) || (opcode == 0xc6))
    {
        size = 1;
    }
    else if (BooleanFlagOn(rex, 0x8))
    {
        size = 8;
    }
    else
    {
        size = (operandSize16 != FALSE) ? 2 : 4;
    }

    //
    // Skip SIB and displacement.
    //
    if (addressSize16 != FALSE)
    {
        if ((mod == 0) && (rm == 6))
        {
            i += 2;
        }
        else if (mod == 1)
        {
            i += 1;
        }
        else if (mod == 2)
        {
            i += 2;
        }
    }
    else
    {
        if (rm == 4)
        {
            if (i >= ByteCount)
            {
                return FALSE;
            }
            if ((mod == 0) && ((Bytes[i] & 0x7) == 5))
            {
                i += 4;
            }
            i += 1;
        }
        else if ((mod == 0) && (rm == 5))
        {
            i += 4;
        }

        if (mod == 1)
        {
            i += 1;
        }
        else if (mod == 2)
        {
            i += 4;
        }
    }

    if ((opcode == 0xc6) || (opcode == 0xc7))
    {
        UINT32 immediateSize;
        UINT64 immediate;

        //
        // imm32 is sign-extended for 64bit operands.
        //
        immediateSize = MV_MIN(size, 4);
        if ((i + immediateSize) > ByteCount)
        {
            return FALSE;
        }
        immediate = 0;
        for (UINT32 j = 0; j < immediateSize; ++j)
        {
            immediate |= ((UINT64)Bytes[i + j] << (j * 8));
        }
        if ((size == 8) && BooleanFlagOn(immediate, 0x80000000ull))
        {
            immediate |= 0xffffffff00000000ull;
        }
        *Value = immediate;
        i += immediateSize;
    }
    else
    {
        UINT64* sourceRegister;

        if (i > ByteCount)
        {
            return FALSE;
        }
        if ((size == 1) && (rex == 0) && (reg >= 4))
        {
            //
            // AH, CH, DH or BH.
            //
            sourceRegister = SvmSelectEffectiveRegister(GuestContext, reg - 4);
            *Value = (*sourceRegister >> 8) & MAXUINT8;
        }
        else
        {
            sourceRegister = SvmSelectEffectiveRegister(GuestContext,
                                                        reg | (BooleanFlagOn(rex, 0x4) ? 8 : 0));
            *Value = *sourceRegister;
        }
        if (size < 8)
        {
            *Value &= ((1ull << (size * 8)) - 1);
        }
        if (opcode == 0x87)
        {
            *XchgRegister = sourceRegister;
        }
    }

    *InstructionLength = i;
    *OperandSize = size;
    return TRUE;
}

/*!
    @brief Fetches the bytes of the guest instruction at RIP.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[out] Bytes - The buffer to receive up to 15 instruction bytes.

    @return The number of bytes fetched.
 */
static
UINT32
SvmFetchGuestInstruction (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _Out_writes_bytes_(15) UINT8* bytes
    )
{
    VMCB* vmcb;
    UINT32 byteCount;

    vmcb = GuestContext->Vmcb;

    //
    // Get the instruction bytes. With decode assists, the processor provides
    // them. Otherwise, read them from guest memory.
    //
    if ((GetSvmContext(GuestContext)->DecodeAssists != FALSE) &&
        (vmcb->ControlArea.NumOfBytesFetched != 0))
    {
        byteCount = MV_MIN(vmcb->ControlArea.NumOfBytesFetched, 15);
        RtlCopyMemory(bytes, vmcb->ControlArea.GuestInstructionBytes, byteCount);
    }
    else
    {
        UINT64 linearAddress;
        MEMORY_ACCESS_ERROR_INFORMATION errorInfo;

        linearAddress = vmcb->StateSaveArea.Cs.Base + vmcb->StateSaveArea.Rip;
        if (!BooleanFlagOn(vmcb->StateSaveArea.Cr0, CR0_PAGING_ENABLE_FLAG))
        {
            byteCount = 15;
            RtlCopyMemory(bytes, GetVirtualAddress(linearAddress), byteCount);
        }
        else
        {
            //
            // Read up to the page boundary first, as the next page may not be
            // mapped. Then try to read the rest.
            //
            byteCount = (UINT32)MV_MIN(15, PAGE_SIZE - (linearAddress & PAGE_MASK));
            if (ReadGuestVirtualAddress(GuestContext->Contexts->MemoryAccessContext,
                                        TRUE,
                                        linearAddress,
                                        bytes,
                                        byteCount,
                                        &errorInfo) == FALSE)
            {
                byteCount = 0;
            }
            else if ((byteCount < 15) &&
                     (ReadGuestVirtualAddress(GuestContext->Contexts->MemoryAccessContext,
                                              TRUE,
                                              linearAddress + byteCount,
                                              bytes + byteCount,
                                              15 - byteCount,
                                              &errorInfo) != FALSE))
            {
                byteCount = 15;
            }
        }
    }

    return byteCount;
}

/*!
    @brief Emulates the write to the xAPIC MMIO page.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] GuestPhysicalAddress - The guest physical address written to.
 */
static
VOID
EmulateApicWrite (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestPhysicalAddress
    )
{
    VMCB* vmcb;
    UINT8 bytes[15];
    UINT32 byteCount;
    UINT32 length;
    UINT64 value64;
    UINT32 value;
    UINT32 operandSize;
    UINT64* xchgRegister;
    volatile UINT32* apicRegister;
    volatile UINT32* apicPage;

    vmcb = GuestContext->Vmcb;

    byteCount = SvmFetchGuestInstruction(GuestContext, bytes);

    if (DecodeMemoryWrite(GuestContext,
                          bytes,
                          byteCount,
                          &length,
                          &value64,
                          &operandSize,
                          &xchgRegister) == FALSE)
    {
        DumpVmcb(vmcb);
        LOG_ERROR("Unsupported instruction writing to APIC %016llx (%u bytes): "
                  "%02x %02x %02x %02x %02x %02x %02x %02x",
                  GuestPhysicalAddress, byteCount,
                  bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5], bytes[6], bytes[7]);
        MV_PANIC();
    }
    value = (UINT32)value64;

    //
    // Access the APIC page through the host (identity) mapping.
    //
    apicPage = GetVirtualAddress(GuestPhysicalAddress & ~PAGE_MASK);
    apicRegister = GetVirtualAddress(GuestPhysicalAddress);

    if (xchgRegister != NULL)
    {
        *xchgRegister = *apicRegister;
    }

    if ((GuestPhysicalAddress & PAGE_MASK) == APIC_REGISTER_ICR_LOW)
    {
        ProcessIcrWrite(GuestContext,
                        value,
                        apicPage[APIC_REGISTER_ICR_HIGH / sizeof(UINT32)] >> 24,
                        FALSE);
    }
    *apicRegister = value;

    vmcb->StateSaveArea.Rip += length;
    vmcb->ControlArea.InterruptShadow = 0;
}

/*!
    @brief Emulates and logs a guest write to the PCIe ECAM (MMCONFIG) range.

    @details ECAM is write-protected by NPT (see NestedPageTables.c). Each write
        is decoded, performed through the host identity mapping and logged as
        "EC<cpu> #<seq> <bus>:<dev>.<fn>+<reg>=<value>/<size> rip=<rip>". When
        the instruction cannot be decoded, the 2MB page is made writable so the
        guest can continue, and tracing for that page stops.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] GuestPhysicalAddress - The guest physical address written to.
 */
static volatile UINT32 g_SvmTraceWriteSequence;

//
// TRUE once the Windows kernel initializes (KeInitAmd64SpecificState #DE).
// MMIO writes before that (firmware USB polling) are emulated but not logged.
//
static volatile BOOLEAN g_SvmTraceMmioLogEnabled;

//
// The number of traced MMIO writes not logged (NVMe doorbells), approximate.
//
static volatile UINT32 g_SvmTraceQuietWrites;

/*!
    @brief Returns the next global sequence number of traced writes.
 */
static
UINT32
SvmTraceNextSequence (
    VOID
    )
{
    UINT32 seq;

    do
    {
        seq = g_SvmTraceWriteSequence;
    } while (MV_INTERLOCKED_COMPARE_EXCHANGE(&g_SvmTraceWriteSequence, seq + 1, seq) != seq);
    return seq + 1;
}

/*!
    @brief Performs a decoded guest write through the host identity mapping and
        completes the instruction.
 */
static
VOID
SvmPerformTracedWrite (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestPhysicalAddress,
    _In_ UINT32 Length,
    _In_ UINT64 Value,
    _In_ UINT32 Size,
    _In_opt_ UINT64* XchgRegister
    )
{
    VOID* target;
    UINT64 oldValue;

    target = GetVirtualAddress(GuestPhysicalAddress);
    switch (Size)
    {
        case 1:
            oldValue = *(volatile UINT8*)target;
            *(volatile UINT8*)target = (UINT8)Value;
            break;
        case 2:
            oldValue = *(volatile UINT16*)target;
            *(volatile UINT16*)target = (UINT16)Value;
            break;
        case 4:
            oldValue = *(volatile UINT32*)target;
            *(volatile UINT32*)target = (UINT32)Value;
            break;
        default:
            oldValue = *(volatile UINT64*)target;
            *(volatile UINT64*)target = Value;
            break;
    }

    if (XchgRegister != NULL)
    {
        if (Size == 2)
        {
            *XchgRegister = (*XchgRegister & ~0xffffull) | oldValue;
        }
        else
        {
            *XchgRegister = oldValue;
        }
    }

    GuestContext->Vmcb->StateSaveArea.Rip += Length;
    GuestContext->Vmcb->ControlArea.InterruptShadow = 0;
}

#define SVM_MMIO_RIP_TABLE_SIZE     512
#define SVM_MMIO_LOG_PER_RIP        64
#define SVM_GDB_STUB                1   // 1: run the GDB stub on serial after a triple fault
#define SVM_GDB_STUB_AT_KEINIT      1   // TEST: also stop in the GDB stub at KeInitAmd64SpecificState
#define SVM_MMIO_LOG_ALL            1   // 1: log every traced MMIO write, no per-RIP limit

static volatile UINT64 g_SvmMmioRip[SVM_MMIO_RIP_TABLE_SIZE];
static volatile UINT32 g_SvmMmioRipCount[SVM_MMIO_RIP_TABLE_SIZE];

/*!
    @brief Returns TRUE if the write from the instruction should be logged.
        Racy by design: an occasional extra or missing line is fine.
 */
static
BOOLEAN
SvmMmioRipLogAllowed (
    _In_ UINT64 Rip
    )
{
    UINT32 index = (UINT32)((Rip ^ (Rip >> 9) ^ (Rip >> 18)) % SVM_MMIO_RIP_TABLE_SIZE);

    for (UINT32 i = 0; i < SVM_MMIO_RIP_TABLE_SIZE; ++i)
    {
        UINT32 slot = (index + i) % SVM_MMIO_RIP_TABLE_SIZE;

        if (g_SvmMmioRip[slot] == 0)
        {
            g_SvmMmioRip[slot] = Rip;
        }
        if (g_SvmMmioRip[slot] == Rip)
        {
            return (++g_SvmMmioRipCount[slot] <= SVM_MMIO_LOG_PER_RIP);
        }
    }
    return FALSE;
}

/*!
    @brief Emulates and logs a guest write to a traced MMIO range.

    @details Logged as "MM<cpu> #<seq> <name>+<offset>=<value>/<size> rip=<rip>".
        The sequence number is shared with ECAM writes. When the instruction
        cannot be decoded, the 4KB page is made writable and no longer traced.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] GuestPhysicalAddress - The guest physical address written to.

    @param[in] Index - The index of the traced range.
 */
static
VOID
SvmHandleMmioWrite (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestPhysicalAddress,
    _In_ UINT32 Index
    )
{
    VMCB* vmcb;
    SVM_SHARED_CONTEXT* svmContext;
    UINT8 bytes[15];
    UINT32 byteCount;
    UINT32 length;
    UINT64 value;
    UINT32 size;
    UINT64* xchgRegister;
    UINT64* entry;

    vmcb = GuestContext->Vmcb;
    svmContext = GetSvmContext(GuestContext);
    entry = NptGetLeafEntry(svmContext, GuestPhysicalAddress);

    if ((entry == NULL) || BooleanFlagOn(*entry, (1ull << 1)))
    {
        SvmFlushGuestTlb(GuestContext);
        return;
    }

    byteCount = SvmFetchGuestInstruction(GuestContext, bytes);
    if ((DecodeMemoryWrite(GuestContext,
                           bytes,
                           byteCount,
                           &length,
                           &value,
                           &size,
                           &xchgRegister) == FALSE) ||
        ((GuestPhysicalAddress & (size - 1)) != 0))
    {
        LOG_ERROR("MM%u unsupported write to %a %016llx rip=%016llx: "
                  "%02x %02x %02x %02x %02x %02x %02x %02x. Untracing the page.",
                  GuestContext->Contexts->ProcessorNumber,
                  svmContext->MmioTraceName[Index],
                  GuestPhysicalAddress,
                  vmcb->StateSaveArea.Rip,
                  bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5], bytes[6], bytes[7]);
        *entry |= (1ull << 1);
        SvmFlushGuestTlb(GuestContext);
        return;
    }

    //
    // Log the first SVM_MMIO_LOG_PER_RIP writes of each instruction, then only
    // count (eg, NVMe doorbells, xHCI event ring dequeue pointer).
    //
    if ((g_SvmTraceMmioLogEnabled == FALSE) ||
        ((SVM_MMIO_LOG_ALL == 0) &&
         (SvmMmioRipLogAllowed(vmcb->StateSaveArea.Rip) == FALSE)))
    {
        if (g_SvmTraceMmioLogEnabled != FALSE)
        {
            (VOID)MV_INTERLOCKED_COMPARE_EXCHANGE(&g_SvmTraceQuietWrites,
                                                  g_SvmTraceQuietWrites + 1,
                                                  g_SvmTraceQuietWrites);
        }
        SvmPerformTracedWrite(GuestContext, GuestPhysicalAddress, length, value, size, xchgRegister);
        return;
    }

    LOG_INFO("MM%u #%u %a %llx=%llx/%u rip=%llx",
             GuestContext->Contexts->ProcessorNumber,
             SvmTraceNextSequence(),
             svmContext->MmioTraceName[Index],
             GuestPhysicalAddress,
             value,
             size,
             vmcb->StateSaveArea.Rip);

    SvmPerformTracedWrite(GuestContext, GuestPhysicalAddress, length, value, size, xchgRegister);
}

static
VOID
SvmHandleEcamWrite (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 GuestPhysicalAddress
    )
{
    VMCB* vmcb;
    SVM_SHARED_CONTEXT* svmContext;
    UINT8 bytes[15];
    UINT32 byteCount;
    UINT32 length;
    UINT64 value;
    UINT32 size;
    UINT64* xchgRegister;
    UINT64 offset;
    UINT64 oldValue;
    UINT32 pdIndex;
    UINT32 seq;
    VOID* target;

    vmcb = GuestContext->Vmcb;
    svmContext = GetSvmContext(GuestContext);
    pdIndex = (UINT32)((GuestPhysicalAddress >> 21) & 0x1ff);

    //
    // Another processor may have made the page writable after a decode
    // failure. Flush the stale translation and retry.
    //
    if (BooleanFlagOn(svmContext->EcamPd[pdIndex], (1ull << 1)))
    {
        SvmFlushGuestTlb(GuestContext);
        return;
    }

    byteCount = SvmFetchGuestInstruction(GuestContext, bytes);
    if ((DecodeMemoryWrite(GuestContext,
                           bytes,
                           byteCount,
                           &length,
                           &value,
                           &size,
                           &xchgRegister) == FALSE) ||
        ((GuestPhysicalAddress & (size - 1)) != 0))
    {
        LOG_ERROR("EC%u unsupported write to %016llx rip=%016llx: "
                  "%02x %02x %02x %02x %02x %02x %02x %02x. Untracing the 2MB page.",
                  GuestContext->Contexts->ProcessorNumber,
                  GuestPhysicalAddress,
                  vmcb->StateSaveArea.Rip,
                  bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5], bytes[6], bytes[7]);
        svmContext->EcamPd[pdIndex] |= (1ull << 1);
        SvmFlushGuestTlb(GuestContext);
        return;
    }

    seq = SvmTraceNextSequence() - 1;

    offset = GuestPhysicalAddress - svmContext->EcamBasePa;
    LOG_INFO("EC%u #%u %02x:%02x.%x+%03x=%llx/%u rip=%llx",
             GuestContext->Contexts->ProcessorNumber,
             seq + 1,
             (UINT32)(offset >> 20),
             (UINT32)((offset >> 15) & 0x1f),
             (UINT32)((offset >> 12) & 0x7),
             (UINT32)(offset & 0xfff),
             value,
             size,
             vmcb->StateSaveArea.Rip);

    //
    // Drop writes that put the PSP/CCP function (04:00.2, PMCSR at 0x54) into
    // a low power state, to test whether D3 on it hangs the system.
    //
    if (((offset >> 12) == ((4 << 8) | (0 << 3) | 2)) &&
        ((offset & 0xffc) == 0x54) &&
        (((offset & 0x3) == 0) && ((value & 0x3) != 0)))
    {
        LOG_INFO("EC%u #%u dropped D%u write to PSP PMCSR",
                 GuestContext->Contexts->ProcessorNumber,
                 seq + 1,
                 (UINT32)(value & 0x3));
        if (xchgRegister != NULL)
        {
            *xchgRegister = *(volatile UINT32*)GetVirtualAddress(GuestPhysicalAddress);
        }
        vmcb->StateSaveArea.Rip += length;
        vmcb->ControlArea.InterruptShadow = 0;
        return;
    }

    target = GetVirtualAddress(GuestPhysicalAddress);
    switch (size)
    {
        case 1:
            oldValue = *(volatile UINT8*)target;
            *(volatile UINT8*)target = (UINT8)value;
            break;
        case 2:
            oldValue = *(volatile UINT16*)target;
            *(volatile UINT16*)target = (UINT16)value;
            break;
        case 4:
            oldValue = *(volatile UINT32*)target;
            *(volatile UINT32*)target = (UINT32)value;
            break;
        default:
            oldValue = *(volatile UINT64*)target;
            *(volatile UINT64*)target = value;
            break;
    }

    if (xchgRegister != NULL)
    {
        if (size == 2)
        {
            *xchgRegister = (*xchgRegister & ~0xffffull) | oldValue;
        }
        else
        {
            *xchgRegister = oldValue;
        }
    }

    vmcb->StateSaveArea.Rip += length;
    vmcb->ControlArea.InterruptShadow = 0;
}

/*!
    @brief Handles #VMEXIT due to nested page fault.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmNestedPageFault (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    UINT64 faultInfo;
    UINT64 faultPhysicalAddress;

    faultInfo = GuestContext->Vmcb->ControlArea.ExitInfo1;
    faultPhysicalAddress = GuestContext->Vmcb->ControlArea.ExitInfo2;

    if (((faultPhysicalAddress & ~PAGE_MASK) == GetSvmContext(GuestContext)->ApicBasePa) &&
        BooleanFlagOn(faultInfo, SVM_NPF_INFO1_WRITE))
    {
        EmulateApicWrite(GuestContext, faultPhysicalAddress);
        return;
    }

    if ((GetSvmContext(GuestContext)->EcamSize != 0) &&
        (faultPhysicalAddress >= GetSvmContext(GuestContext)->EcamBasePa) &&
        (faultPhysicalAddress < (GetSvmContext(GuestContext)->EcamBasePa +
                                 GetSvmContext(GuestContext)->EcamSize)) &&
        BooleanFlagOn(faultInfo, SVM_NPF_INFO1_WRITE))
    {
        SvmHandleEcamWrite(GuestContext, faultPhysicalAddress);
        return;
    }

    if (BooleanFlagOn(faultInfo, SVM_NPF_INFO1_WRITE))
    {
        SVM_SHARED_CONTEXT* svmContext = GetSvmContext(GuestContext);

        for (UINT32 i = 0; i < svmContext->MmioTraceCount; ++i)
        {
            if ((faultPhysicalAddress >= svmContext->MmioTraceBase[i]) &&
                (faultPhysicalAddress < (svmContext->MmioTraceBase[i] + svmContext->MmioTraceSize[i])))
            {
                SvmHandleMmioWrite(GuestContext, faultPhysicalAddress, i);
                return;
            }
        }
    }

    //
    // Should never happen. NPT identity-maps the physical address space.
    //
    DumpVmcb(GuestContext->Vmcb);
    LOG_ERROR("Unexpected #NPF. IP:%016llx PA:%016llx Info:%016llx",
              GuestContext->VmcsBasedRegisters.Rip,
              faultPhysicalAddress,
              faultInfo);
    MV_PANIC();
}

static
VOID
SvmArmFchWdt (
    VOID
    );

/*!
    @brief Handles #VMEXIT due to #DE.

    @details The same demonstration as in HandleExceptionOrNmi (HostMain.c):
        skip the #DE that triggers the main PatchGuard initialization.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmDivideError (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    static BOOLEAN isKeInitAmd64SpecificStateCalled;

    if ((isKeInitAmd64SpecificStateCalled == FALSE) &&
        ((UINT32)GuestContext->StackBasedRegisters->Rax == (UINT32)0x80000000) &&
        ((UINT32)GuestContext->StackBasedRegisters->Rdx == (UINT32)0xffffffff) &&
        ((UINT32)GuestContext->StackBasedRegisters->R8 == (UINT32)-1))
    {
        UINT64 ntoskrnlBase;

        ntoskrnlBase = FindImageBase(GuestContext, GuestContext->VmcsBasedRegisters.Rip);
        if (ntoskrnlBase != 0)
        {
            LOG_INFO("Found ntoskrnl.exe at %016llx", ntoskrnlBase);
        }

        LOG_INFO("KeInitAmd64SpecificState triggered #DE");
        LOG_INFO("Skipping main PatchGuard initialization.");
        isKeInitAmd64SpecificStateCalled = TRUE;

        //
        // Skip "idiv r8d" (41 F7 F8). #DE is a fault and NRIP is not provided.
        //
        GuestContext->Vmcb->StateSaveArea.Rip += 3;

#if SVM_GDB_STUB_AT_KEINIT
        //
        // Before the watchdogs are armed: "continue" resumes Windows.
        //
        GdbStubRun(GuestContext, 5, TRUE);
#endif
        g_SvmTraceMmioLogEnabled = TRUE;
        LOG_INFO("CPU WDT MSR C0010074 = %016llx", __readmsr(0xc0010074));
#if SVM_WATCHDOG
        SvmArmFchWdt();
#endif
    }
    else
    {
        SvmInjectException(GuestContext->Vmcb, DivideError, FALSE, 0);
    }
}

//
// Tracing for diagnosing guest crashes (Windows resets on Birman+):
//  - a per-processor heartbeat logged on #VMEXIT at most every
//    SVM_TRACE_HEARTBEAT_CYCLES TSC cycles,
//  - #DF and shutdown dumps with guest code, stack, IDT, TSS and MCA banks.
//
#if defined(__GNUC__)
#define MV_READ_TSC()               __builtin_ia32_rdtsc()
#else
#define MV_READ_TSC()               __rdtsc()
#endif
#define SVM_TRACE_MAX_PROCESSORS    64
#define SVM_TRACE_HEARTBEAT_CYCLES  (4ull * 1000 * 1000 * 1000)
#define SVM_TRACE_MAX_DF_LOGS       4

static UINT64 g_SvmTraceLastTsc[SVM_TRACE_MAX_PROCESSORS];
static UINT64 g_SvmTraceExitCount[SVM_TRACE_MAX_PROCESSORS];
static UINT32 g_SvmTraceDfCount[SVM_TRACE_MAX_PROCESSORS];

/*!
    @brief Counts #VMEXITs and periodically logs where the guest runs.

    @param[in] GuestContext - The pointer to the guest context.
 */
static
VOID
SvmTraceHeartbeat (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    CONST VMCB_STATE_SAVE_AREA* state;
    UINT32 cpu;
    UINT64 now;

    cpu = GuestContext->Contexts->ProcessorNumber;
    if (cpu >= SVM_TRACE_MAX_PROCESSORS)
    {
        return;
    }

    g_SvmTraceExitCount[cpu]++;
    now = MV_READ_TSC();
    if ((now - g_SvmTraceLastTsc[cpu]) < SVM_TRACE_HEARTBEAT_CYCLES)
    {
        return;
    }
    g_SvmTraceLastTsc[cpu] = now;

    state = &GuestContext->Vmcb->StateSaveArea;
    LOG_INFO("HB%u t=%llu n=%llu q=%u x=%llx rip=%llx rsp=%llx cr3=%llx if=%u",
             cpu,
             now >> 20,
             g_SvmTraceExitCount[cpu],
             g_SvmTraceQuietWrites,
             GuestContext->Vmcb->ControlArea.ExitCode,
             state->Rip,
             state->Rsp,
             state->Cr3,
             (UINT32)((state->Rflags >> 9) & 1));
}


//
// Stall watchdog. TSCs differ between processors (Windows writes them), so
// progress is measured with per-processor #VMEXIT counts sampled against the
// ACPI PM timer (3.579545 MHz, 24 bit, I/O 0x408). About every
// SVM_WD_CHECK_CYCLES (local TSC), an exiting processor samples the others;
// one whose exit count did not change for SVM_WD_STALL_PMT gets an NMI, which
// is intercepted (SVM_EXIT_NMI) and makes it dump its guest state. No response
// within SVM_WD_NMI_TIMEOUT_PMT means it does not reach an instruction
// boundary: stalled in hardware (eg, an access that never completes).
//
// Also arms the FCH watchdog timer (WDT) when the Windows kernel starts and
// restarts it from #VMEXITs, so that the system resets SVM_FCH_WDT_SECONDS
// after the last #VMEXIT on any processor, keeping MCA and reset status for
// the next boot (warm reset).
//
#define SVM_WD_CHECK_CYCLES         (2500ull * 1000 * 1000)
#define SVM_WD_PMT_HZ               3579545ull
#define SVM_WD_STALL_PMT            (2 * SVM_WD_PMT_HZ)
#define SVM_WD_NMI_TIMEOUT_PMT      (1 * SVM_WD_PMT_HZ)
#define SVM_WD_MAX_REPORTS          6
#define SVM_WD_PM_TIMER_PORT        0x408

#define SVM_FCH_PM_BASE             0xfed80300ull
#define SVM_FCH_WDT_BASE            0xfed80b00ull
#define SVM_FCH_WDT_SECONDS         10
#define SVM_FCH_WDT_PET_CYCLES      (2500ull * 1000 * 1000)

static volatile UINT64 g_SvmWdSnapCount[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT64 g_SvmWdSnapPmt[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT64 g_SvmWdLastRip[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT64 g_SvmWdLastExitCode[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT64 g_SvmWdNmiSentPmt[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT32 g_SvmWdNmiPending[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT32 g_SvmWdState[SVM_TRACE_MAX_PROCESSORS];   // 0 ok, 1 NMI sent, 2 no response
static volatile UINT32 g_SvmWdReports[SVM_TRACE_MAX_PROCESSORS];
static UINT64 g_SvmWdLastCheckTsc[SVM_TRACE_MAX_PROCESSORS];
static UINT64 g_SvmWdLastPetTsc[SVM_TRACE_MAX_PROCESSORS];
static volatile UINT32 g_SvmWdCheckLock;
static UINT64 g_SvmWdPmt64;
static UINT32 g_SvmWdPmtLast;
static volatile BOOLEAN g_SvmFchWdtArmed;

static
UINT32
SvmReadPmTimer (
    VOID
    )
{
#if defined(__GNUC__)
    UINT32 value;

    __asm__ __volatile__ ("inl %w1, %0" : "=a" (value) : "Nd" ((UINT16)SVM_WD_PM_TIMER_PORT));
    return value & 0xffffff;
#else
    return __indword(SVM_WD_PM_TIMER_PORT) & 0xffffff;
#endif
}

/*!
    @brief Arms the FCH WDT (reset on expiry, 1 second resolution). Same
        sequence as Linux sp5100_tco for EFCH.
 */
static
VOID
SvmArmFchWdt (
    VOID
    )
{
    volatile UINT8* pm = (volatile UINT8*)SVM_FCH_PM_BASE;
    volatile UINT32* wdt = (volatile UINT32*)SVM_FCH_WDT_BASE;
    UINT32 control;

    LOG_INFO("FCH WDT before: PM00=%02x PM03=%02x ctl=%08x cnt=%08x",
             pm[0x00], pm[0x03], wdt[0], wdt[1]);

    pm[0x00] |= (1u << 7);                          // DecodeEn WDT timer enable
    pm[0x03] = (UINT8)((pm[0x03] & ~0x0cu) | 0x03); // WDT enable, 1 s resolution

    control = wdt[0];
    control |= (1u << 1);                           // clear Fired
    control &= ~(1u << 2);                          // action: reset
    wdt[0] = control;
    wdt[1] = SVM_FCH_WDT_SECONDS;
    wdt[0] = wdt[0] | (1u << 0);                    // start
    wdt[0] = wdt[0] | (1u << 7);                    // trigger (load count)

    LOG_INFO("FCH WDT armed (%u s): PM00=%02x PM03=%02x ctl=%08x cnt=%08x",
             SVM_FCH_WDT_SECONDS, pm[0x00], pm[0x03], wdt[0], wdt[1]);
    g_SvmFchWdtArmed = TRUE;
}

/*!
    @brief Sends NMI to the processor with the APIC ID.
 */
static
VOID
SvmWdSendNmi (
    _In_ CONST GUEST_CONTEXT* GuestContext,
    _In_ UINT32 ApicId
    )
{
    IA32_APIC_BASE_REGISTER apicBase;

    apicBase.Flags = __readmsr(IA32_APIC_BASE);
    if (apicBase.EnableX2ApicMode != FALSE)
    {
        __writemsr(SVM_MSR_X2APIC_ICR, ((UINT64)ApicId << 32) | (4u << 8));
    }
    else
    {
        volatile UINT32* apic;
        UINT32 icrHigh;

        //
        // Preserve ICR high, which the guest may have written but not yet
        // used (writes to ICR low are emulated, see EmulateApicWrite).
        //
        apic = GetVirtualAddress(GetSvmContext(GuestContext)->ApicBasePa);
        icrHigh = apic[APIC_REGISTER_ICR_HIGH / sizeof(UINT32)];
        apic[APIC_REGISTER_ICR_HIGH / sizeof(UINT32)] = (ApicId << 24);
        apic[APIC_REGISTER_ICR_LOW / sizeof(UINT32)] = (4u << 8);
        for (UINT32 i = 0; (i < 100000) &&
                           BooleanFlagOn(apic[APIC_REGISTER_ICR_LOW / sizeof(UINT32)], (1u << 12)); ++i)
        {
            MV_YIELD_PROCESSOR();
        }
        apic[APIC_REGISTER_ICR_HIGH / sizeof(UINT32)] = icrHigh;
    }
}

/*!
    @brief Records this #VMEXIT, restarts the FCH WDT and checks other
        processors for stalls.
 */
static
VOID
SvmWatchdog (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    SVM_SHARED_CONTEXT* svmContext;
    UINT32 cpu;
    UINT32 count;
    UINT32 pmt;
    UINT64 now;

    cpu = GuestContext->Contexts->ProcessorNumber;
    if (cpu >= SVM_TRACE_MAX_PROCESSORS)
    {
        return;
    }

    g_SvmWdLastRip[cpu] = GuestContext->Vmcb->StateSaveArea.Rip;
    g_SvmWdLastExitCode[cpu] = GuestContext->Vmcb->ControlArea.ExitCode;

    if ((g_SvmWdState[cpu] != 0) &&
        (GuestContext->Vmcb->ControlArea.ExitCode != SVM_EXIT_NMI))
    {
        LOG_INFO("WD: CPU%u exits again (x=%llx rip=%llx)",
                 cpu, GuestContext->Vmcb->ControlArea.ExitCode,
                 GuestContext->Vmcb->StateSaveArea.Rip);
        g_SvmWdState[cpu] = 0;
    }

    if (g_SvmTraceMmioLogEnabled == FALSE)
    {
        return;
    }

    now = MV_READ_TSC();
    if ((g_SvmFchWdtArmed != FALSE) && ((now - g_SvmWdLastPetTsc[cpu]) > SVM_FCH_WDT_PET_CYCLES))
    {
        volatile UINT32* wdt = (volatile UINT32*)SVM_FCH_WDT_BASE;

        g_SvmWdLastPetTsc[cpu] = now;
        wdt[0] = wdt[0] | (1u << 7);
    }

    if ((now - g_SvmWdLastCheckTsc[cpu]) < SVM_WD_CHECK_CYCLES)
    {
        return;
    }
    g_SvmWdLastCheckTsc[cpu] = now;

    if (MV_INTERLOCKED_COMPARE_EXCHANGE(&g_SvmWdCheckLock, 1, 0) != 0)
    {
        return;
    }

    //
    // Extend the 24 bit PM timer. Checks run about every second, well within
    // the 4.7 seconds wrap period, as long as any processor exits.
    //
    pmt = SvmReadPmTimer();
    g_SvmWdPmt64 += ((pmt - g_SvmWdPmtLast) & 0xffffff);
    g_SvmWdPmtLast = pmt;

    svmContext = GetSvmContext(GuestContext);
    count = MV_MIN(svmContext->NumberOfProcessors, SVM_TRACE_MAX_PROCESSORS);
    for (UINT32 i = 0; i < count; ++i)
    {
        UINT64 exits = g_SvmTraceExitCount[i];

        if (exits != g_SvmWdSnapCount[i])
        {
            g_SvmWdSnapCount[i] = exits;
            g_SvmWdSnapPmt[i] = g_SvmWdPmt64;
            continue;
        }

        if ((g_SvmWdState[i] == 0) &&
            ((g_SvmWdPmt64 - g_SvmWdSnapPmt[i]) > SVM_WD_STALL_PMT) &&
            (g_SvmWdReports[i] < SVM_WD_MAX_REPORTS))
        {
            g_SvmWdReports[i]++;
            LOG_INFO("WD: CPU%u no exit for %llu ms (last x=%llx rip=%llx), sending NMI",
                     i, (g_SvmWdPmt64 - g_SvmWdSnapPmt[i]) * 1000 / SVM_WD_PMT_HZ,
                     g_SvmWdLastExitCode[i], g_SvmWdLastRip[i]);
            g_SvmWdNmiPending[i] = 1;
            g_SvmWdNmiSentPmt[i] = g_SvmWdPmt64;
            g_SvmWdState[i] = 1;
            SvmWdSendNmi(GuestContext, svmContext->Processors[i].ApicId);
        }
        else if ((g_SvmWdState[i] == 1) &&
                 (g_SvmWdNmiPending[i] != 0) &&
                 ((g_SvmWdPmt64 - g_SvmWdNmiSentPmt[i]) > SVM_WD_NMI_TIMEOUT_PMT))
        {
            LOG_ERROR("WD: CPU%u did not take the NMI within %llu ms: stalled in hardware "
                      "(last x=%llx rip=%llx)",
                      i, (g_SvmWdPmt64 - g_SvmWdNmiSentPmt[i]) * 1000 / SVM_WD_PMT_HZ,
                      g_SvmWdLastExitCode[i], g_SvmWdLastRip[i]);
            g_SvmWdState[i] = 2;
        }
    }

    (VOID)MV_INTERLOCKED_COMPARE_EXCHANGE(&g_SvmWdCheckLock, 0, 1);
}

static
VOID
SvmDumpGuestDetails (
    _In_ CONST GUEST_CONTEXT* GuestContext
    );

/*!
    @brief Handles #VMEXIT due to NMI: dumps the guest state for the watchdog
        NMI, or re-injects NMI from others.
 */
static
VOID
HandleSvmNmi (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    UINT32 cpu;
    CONST VMCB_STATE_SAVE_AREA* state;

    //
    // Take the pending NMI with the host IDT, which discards it.
    //
    __svm_stgi();
    __svm_clgi();

    cpu = GuestContext->Contexts->ProcessorNumber;
    if ((cpu < SVM_TRACE_MAX_PROCESSORS) && (g_SvmWdNmiPending[cpu] != 0))
    {
        g_SvmWdNmiPending[cpu] = 0;
        state = &GuestContext->Vmcb->StateSaveArea;
        LOG_INFO("WD: CPU%u took the NMI: rip=%llx rsp=%llx cr3=%llx if=%u cpl=%u",
                 cpu, state->Rip, state->Rsp, state->Cr3,
                 (UINT32)((state->Rflags >> 9) & 1), (UINT32)state->Cpl);
        SvmDumpGuestDetails(GuestContext);
        return;
    }

    GuestContext->Vmcb->ControlArea.EventInj =
        SVM_EVENT_INJECTION(Nmi, SVM_EVENT_TYPE_NMI, FALSE, 0);
}

/*!
    @brief Logs guest registers, code, stack, IDT, TSS and MCA banks.

    @param[in] GuestContext - The pointer to the guest context.
 */
static
VOID
SvmDumpGuestDetails (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    static CONST UINT8 vectors[] = { 2, 8, 12, 13, 14, 18 };
    CONST VMCB_STATE_SAVE_AREA* state;
    CONST GUEST_REGISTERS* r;
    MEMORY_ACCESS_CONTEXT* mac;
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
    UINT8 code[16];
    UINT64 stack[16];
    UINT64 gate[2];
    UINT8 tss[0x68];
    UINT64 mcgCap;
    UINT32 bankCount;

    state = &GuestContext->Vmcb->StateSaveArea;
    r = GuestContext->StackBasedRegisters;
    mac = GuestContext->Contexts->MemoryAccessContext;

    LOG_ERROR("RBX %llx RCX %llx RDX %llx RSI %llx RDI %llx RBP %llx",
              r->Rbx, r->Rcx, r->Rdx, r->Rsi, r->Rdi, r->Rbp);
    LOG_ERROR("R8 %llx R9 %llx R10 %llx R11 %llx R12 %llx R13 %llx R14 %llx R15 %llx",
              r->R8, r->R9, r->R10, r->R11, r->R12, r->R13, r->R14, r->R15);
    LOG_ERROR("KernelGsBase %llx Star %llx LStar %llx SfMask %llx SysenterEsp %llx",
              state->KernelGsBase, state->Star, state->LStar, state->SfMask, state->SysenterEsp);

    if (ReadGuestVirtualAddress(mac, TRUE, state->Cs.Base + state->Rip,
                                code, sizeof(code), &errorInfo) != FALSE)
    {
        LOG_ERROR("Code: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                  code[0], code[1], code[2], code[3], code[4], code[5], code[6], code[7],
                  code[8], code[9], code[10], code[11], code[12], code[13], code[14], code[15]);
    }
    else
    {
        LOG_ERROR("Code at %llx is not readable", state->Cs.Base + state->Rip);
    }

    if (ReadGuestVirtualAddress(mac, TRUE, state->Rsp, stack, sizeof(stack), &errorInfo) != FALSE)
    {
        for (UINT32 i = 0; i < RTL_NUMBER_OF(stack); i += 4)
        {
            LOG_ERROR("Stack +%02x: %016llx %016llx %016llx %016llx",
                      i * 8, stack[i], stack[i + 1], stack[i + 2], stack[i + 3]);
        }
    }
    else
    {
        LOG_ERROR("Stack at %llx is not readable", state->Rsp);
    }

    for (UINT32 i = 0; i < RTL_NUMBER_OF(vectors); ++i)
    {
        UINT64 offset;

        if (((UINT64)vectors[i] * 16 + 15) > state->Idtr.Limit)
        {
            LOG_ERROR("IDT[%u] beyond the limit", vectors[i]);
            continue;
        }
        if (ReadGuestVirtualAddress(mac, TRUE, state->Idtr.Base + (UINT64)vectors[i] * 16,
                                    gate, sizeof(gate), &errorInfo) == FALSE)
        {
            LOG_ERROR("IDT[%u] is not readable", vectors[i]);
            continue;
        }
        offset = (gate[0] & 0xffff) |
                 ((gate[0] >> 32) & 0xffff0000) |
                 ((gate[1] & 0xffffffff) << 32);
        LOG_ERROR("IDT[%u] handler %016llx sel %04x ist %u attr %02x",
                  vectors[i], offset,
                  (UINT32)((gate[0] >> 16) & 0xffff),
                  (UINT32)((gate[0] >> 32) & 0x7),
                  (UINT32)((gate[0] >> 40) & 0xff));
    }

    if ((state->Tr.Base != 0) &&
        (ReadGuestVirtualAddress(mac, TRUE, state->Tr.Base, tss, sizeof(tss), &errorInfo) != FALSE))
    {
        UINT64 ist[8];

        RtlCopyMemory(&ist[0], &tss[0x04], sizeof(UINT64));
        RtlCopyMemory(&ist[1], &tss[0x24], sizeof(UINT64) * 7);
        LOG_ERROR("TSS RSP0 %llx IST1 %llx IST2 %llx IST3 %llx IST4 %llx",
                  ist[0], ist[1], ist[2], ist[3], ist[4]);
    }
    else
    {
        LOG_ERROR("TSS at %llx is not readable", state->Tr.Base);
    }

    mcgCap = __readmsr(IA32_MCG_CAP);
    bankCount = (UINT32)(mcgCap & 0xff);
    LOG_ERROR("MCG_CAP %llx MCG_STATUS %llx", mcgCap, __readmsr(IA32_MCG_STATUS));
    for (UINT32 i = 0; (i < bankCount) && (i < 32); ++i)
    {
        UINT64 status;

        status = __readmsr(0x401 + i * 4);
        if ((status >> 63) == 0)
        {
            continue;
        }
        LOG_ERROR("MC%u STATUS %016llx ADDR %016llx MISC %016llx",
                  i, status,
                  ((status >> 58) & 1) ? __readmsr(0x402 + i * 4) : 0,
                  ((status >> 59) & 1) ? __readmsr(0x403 + i * 4) : 0);
    }
}

/*!
    @brief Logs the raw guest page-table entries used to translate a VA.
 */
static
VOID
SvmWalkGuestVa (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Cr3,
    _In_ UINT64 Va
    )
{
    static CONST CHAR* names[] = { "PML4E", "PDPTE", "PDE", "PTE" };
    UINT64 table;
    UINT64 entry;

    table = Cr3 & 0x000ffffffffff000ull;
    for (UINT32 level = 0; level < 4; ++level)
    {
        UINT32 index;

        index = (UINT32)((Va >> (39 - level * 9)) & 0x1ff);
        entry = ReadGuestPhysicalUInt64(Mac, table + index * 8ull);
        LOG_ERROR("WL walk %llx %a[%u] @%llx = %016llx", Va, names[level], index,
                  table + index * 8ull, entry);
        if ((entry & 1) == 0)
        {
            return;
        }
        if ((level == 1 || level == 2) && ((entry & 0x80) != 0))
        {
            return;
        }
        table = entry & 0x000ffffffffff000ull;
    }
}

/*!
    @brief Reads a guest VA as UINT64, logging if not readable.
 */
static
BOOLEAN
SvmReadGuestQ (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Va,
    _Out_ UINT64* Value
    )
{
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;

    *Value = 0;
    return ReadGuestVirtualAddress(Mac, TRUE, Va, Value, sizeof(*Value), &errorInfo);
}

/*!
    @brief Translates a guest VA without logging. Handles 1GB and 2MB pages.
 */
static
BOOLEAN
SvmGuestVaToPa (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Cr3,
    _In_ UINT64 Va,
    _Out_ UINT64* Pa
    )
{
    UINT64 table;
    UINT64 entry;

    *Pa = 0;
    table = Cr3 & 0x000ffffffffff000ull;
    for (UINT32 level = 0; level < 4; ++level)
    {
        UINT32 shift = 39 - level * 9;

        entry = ReadGuestPhysicalUInt64(Mac, table + ((Va >> shift) & 0x1ff) * 8ull);
        if ((entry & 1) == 0)
        {
            return FALSE;
        }
        if (((level == 1) || (level == 2)) && ((entry & 0x80) != 0))
        {
            UINT64 mask = (1ull << shift) - 1;

            *Pa = (entry & 0x000ffffffffff000ull & ~mask) | (Va & mask);
            return TRUE;
        }
        table = entry & 0x000ffffffffff000ull;
    }
    *Pa = table | (Va & 0xfff);
    return TRUE;
}

/*!
    @brief Logs the mapped and unmapped runs of 4KB pages in [Start, End):
        "mapped va-va -> pa-pa" for physically contiguous runs, "HOLE va-va".
 */
static
VOID
SvmLogVaRuns (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Cr3,
    _In_ CONST CHAR* Label,
    _In_ UINT64 Start,
    _In_ UINT64 End
    )
{
    UINT64 runVa = 0, runPa = 0, prevPa = 0;
    BOOLEAN runMapped = FALSE, inRun = FALSE;
    UINT32 lines = 0, holes = 0, pages = 0;

    Start &= ~0xfffull;
    for (UINT64 va = Start; va <= End; va += 0x1000)
    {
        UINT64 pa = 0;
        BOOLEAN mapped = FALSE;
        BOOLEAN last = (va >= End) || (pages++ >= 0x4000);

        if (last == FALSE)
        {
            mapped = SvmGuestVaToPa(Mac, Cr3, va, &pa);
            pa &= ~0xfffull;
            if (mapped == FALSE)
            {
                holes++;
            }
        }
        if (inRun &&
            ((last != FALSE) || (mapped != runMapped) ||
             ((mapped != FALSE) && (pa != prevPa + 0x1000))))
        {
            if (lines++ < 48)
            {
                if (runMapped)
                {
                    LOG_ERROR("WL: %a mapped %llx-%llx -> pa %llx-%llx",
                              Label, runVa, va - 1, runPa, prevPa + 0xfff);
                }
                else
                {
                    LOG_ERROR("WL: %a HOLE   %llx-%llx (%llu pages)",
                              Label, runVa, va - 1, (va - runVa) >> 12);
                }
            }
            inRun = FALSE;
        }
        if (last)
        {
            break;
        }
        if (inRun == FALSE)
        {
            inRun = TRUE;
            runVa = va;
            runPa = pa;
            runMapped = mapped;
        }
        prevPa = pa;
    }
    LOG_ERROR("WL: %a %llx-%llx: %u unmapped pages, %u runs", Label, Start, End, holes, lines);
}

/*!
    @brief Reads a UTF-16 string from a guest VA into ASCII (non-ASCII as '?').
 */
static
VOID
SvmReadGuestWideString (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Va,
    _Out_ CHAR* Out,
    _In_ UINT32 Size
    )
{
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
    UINT16 w[48];
    UINT32 i;

    Out[0] = '\0';
    if ((Va == 0) ||
        (ReadGuestVirtualAddress(Mac, TRUE, Va, w, sizeof(w), &errorInfo) == FALSE))
    {
        Out[0] = '?';
        Out[1] = '\0';
        return;
    }
    for (i = 0; (i < RTL_NUMBER_OF(w)) && (i + 1 < Size) && (w[i] != 0); ++i)
    {
        Out[i] = ((w[i] >= 0x20) && (w[i] < 0x7f)) ? (CHAR)w[i] : '?';
    }
    Out[i] = '\0';
}

/*!
    @brief Finds the PE image containing Va by scanning back for "MZ" and logs
        its base, size, timestamp and CodeView PDB name.
 */
static
VOID
SvmLogImageOf (
    _In_ MEMORY_ACCESS_CONTEXT* Mac,
    _In_ UINT64 Va
    )
{
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;

    for (UINT64 page = Va & ~0xfffull, n = 0; (n < 0x2000) && (page != 0); page -= 0x1000, ++n)
    {
        UINT16 mz;
        UINT32 peOff, pe[2], dbgRva, dbgSize, sizeOfImage;
        UINT32 dbg[7];
        CHAR pdb[64];

        if (ReadGuestVirtualAddress(Mac, TRUE, page, &mz, sizeof(mz), &errorInfo) == FALSE)
        {
            LOG_ERROR("WL: image of %llx: unreadable page %llx while scanning", Va, page);
            return;
        }
        if (mz != 0x5a4d)
        {
            continue;
        }
        if ((ReadGuestVirtualAddress(Mac, TRUE, page + 0x3c, &peOff, 4, &errorInfo) == FALSE) ||
            (peOff > 0x800) ||
            (ReadGuestVirtualAddress(Mac, TRUE, page + peOff, pe, 8, &errorInfo) == FALSE) ||
            (pe[0] != 0x4550))
        {
            continue;
        }
        //
        // PE32+: SizeOfImage at OptionalHeader+0x38, debug directory at +0xa0.
        //
        (VOID)ReadGuestVirtualAddress(Mac, TRUE, page + peOff + 0x18 + 0x38, &sizeOfImage, 4, &errorInfo);
        (VOID)ReadGuestVirtualAddress(Mac, TRUE, page + peOff + 8, &pe[1], 4, &errorInfo);
        pdb[0] = '\0';
        if (ReadGuestVirtualAddress(Mac, TRUE, page + peOff + 0x18 + 0xa0, &dbgRva, 4, &errorInfo) &&
            ReadGuestVirtualAddress(Mac, TRUE, page + peOff + 0x18 + 0xa4, &dbgSize, 4, &errorInfo) &&
            (dbgRva != 0))
        {
            for (UINT32 i = 0; (i < dbgSize / 28) && (i < 8); ++i)
            {
                if (ReadGuestVirtualAddress(Mac, TRUE, page + dbgRva + i * 28, dbg, sizeof(dbg), &errorInfo) &&
                    (dbg[3] == 2))
                {
                    UINT8 cv[24 + 63];

                    if (ReadGuestVirtualAddress(Mac, TRUE, page + dbg[5], cv, sizeof(cv), &errorInfo))
                    {
                        UINT32 j;

                        for (j = 0; (j < 63) && (cv[24 + j] >= 0x20) && (cv[24 + j] < 0x7f); ++j)
                        {
                            pdb[j] = (CHAR)cv[24 + j];
                        }
                        pdb[j] = '\0';
                    }
                    break;
                }
            }
        }
        LOG_ERROR("WL: image of %llx: base %llx size %x timestamp %x pdb '%a' (rva %llx)",
                  Va, page, sizeOfImage, pe[1], pdb, Va - page);
        return;
    }
    LOG_ERROR("WL: image of %llx: no MZ found", Va);
}

/*!
    @brief Logs the winload file table walked by BlTblFindEntry when
        FileTableCompareWithSameAttributes faulted. BlTblFindEntry's RDI
        (table) and RBX (index) are saved by the callee at [rsp+0x20] and
        [rsp+0x30]; R15 still holds the entry count; RSI points to the slot.
 */
static
VOID
SvmDumpWinloadFileTable (
    _In_ CONST GUEST_CONTEXT* GuestContext,
    _In_ MEMORY_ACCESS_CONTEXT* Mac
    )
{
    CONST VMCB_STATE_SAVE_AREA* state = &GuestContext->Vmcb->StateSaveArea;
    UINT64 table = 0, index = 0, count;

    (VOID)SvmReadGuestQ(Mac, state->Rsp + 0x20, &table);
    (VOID)SvmReadGuestQ(Mac, state->Rsp + 0x30, &index);
    count = GuestContext->StackBasedRegisters->R15 & 0xffffffff;
    LOG_ERROR("WL: file table %llx count %llu index %llu slot %llx entry %llx",
              table, count, index, GuestContext->StackBasedRegisters->Rsi,
              GuestContext->StackBasedRegisters->Rcx);

    for (UINT32 i = 0; (i < count) && (i < 64); ++i)
    {
        MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
        UINT64 entry, pa;
        UINT64 e[4];
        CHAR name[48];

        if (SvmReadGuestQ(Mac, table + i * 8ull, &entry) == FALSE)
        {
            LOG_ERROR("WL: file[%u] slot %llx unreadable", i, table + i * 8ull);
            continue;
        }
        if (entry == 0)
        {
            continue;
        }
        if (ReadGuestVirtualAddress(Mac, TRUE, entry, e, sizeof(e), &errorInfo) == FALSE)
        {
            LOG_ERROR("WL: file[%u] %llx NOT MAPPED", i, entry);
            continue;
        }
        (VOID)SvmGuestVaToPa(Mac, state->Cr3, entry, &pa);
        SvmReadGuestWideString(Mac, e[0], name, sizeof(name));
        LOG_ERROR("WL: file[%u] %llx pa %llx: name %llx dev %x flags %x +18 %x '%a'",
                  i, entry, pa, e[0], (UINT32)e[1], (UINT32)e[2], (UINT32)e[3], name);
    }
}

/*!
    @brief Diagnostics for winload 10.0.26100.9949 triple faults that touch an
        unmapped kernel VA: BlMmFreeHeap (RVA 0x1d1e79, heap boundary list) and
        FileTableCompareWithSameAttributes (RVA 0xb145e, file table).
 */
static
VOID
SvmDumpWinloadState (
    _In_ CONST GUEST_CONTEXT* GuestContext
    )
{
    CONST VMCB_STATE_SAVE_AREA* state;
    MEMORY_ACCESS_CONTEXT* mac;
    MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
    UINT8 code[4];
    UINT64 base;
    UINT64 head;
    UINT64 node;
    UINT64 q[6];
    UINT64 v;
    BOOLEAN freeHeap, fileTable;

    state = &GuestContext->Vmcb->StateSaveArea;
    mac = GuestContext->Contexts->MemoryAccessContext;

    if (ReadGuestVirtualAddress(mac, TRUE, state->Rip, code, sizeof(code), &errorInfo) == FALSE)
    {
        code[0] = 0;
    }
    freeHeap = ((state->Rip & 0xfff) == 0xe79) &&
               (code[0] == 0x4c) && (code[1] == 0x39) && (code[2] == 0x41) && (code[3] == 0x20);
    fileTable = ((state->Rip & 0xfff) == 0x45e) &&
                (code[0] == 0x39) && (code[1] == 0x41) && (code[2] == 0x08) && (code[3] == 0x75);

    //
    // Translation of the faulting address and the mapped/unmapped pages of
    // the 2MB region around it.
    //
    SvmWalkGuestVa(mac, state->Cr3, state->Cr2);
    SvmLogVaRuns(mac, state->Cr3, "cr2-2M", state->Cr2 & ~0x1fffffull, (state->Cr2 & ~0x1fffffull) + 0x200000);

    if ((freeHeap == FALSE) && (fileTable == FALSE))
    {
        LOG_ERROR("WL: not a known winload fault (code %02x %02x %02x %02x)",
                  code[0], code[1], code[2], code[3]);
        LogFirmwareMemoryMap(0, 0);
        return;
    }
    base = state->Rip - (freeHeap ? 0x1d1e79 : 0xb145e);
    LOG_ERROR("WL: %a fault, winload base %llx",
              freeHeap ? "BlMmFreeHeap" : "FileTableCompareWithSameAttributes", base);

    if (freeHeap)
    {
        SvmWalkGuestVa(mac, state->Cr3, GuestContext->StackBasedRegisters->R8);
    }
    else
    {
        SvmDumpWinloadFileTable(GuestContext, mac);
    }

    //
    // Execution contexts (Firmware 0x357e80, Application 0x357ec0, Current 0x357e60).
    //
    if (SvmReadGuestQ(mac, base + 0x357e60, &v))
    {
        LOG_ERROR("WL: CurrentExecutionContext %llx (fw %llx app %llx)",
                  v, base + 0x357e80, base + 0x357ec0);
    }
    for (UINT32 c = 0; c < 2; ++c)
    {
        UINT64 ctx[8];

        if (ReadGuestVirtualAddress(mac, TRUE, base + 0x357e80 + c * 0x40ull, ctx, sizeof(ctx), &errorInfo))
        {
            LOG_ERROR("WL: %a ctx %llx %llx %llx %llx %llx %llx %llx %llx",
                      (c == 0) ? "fw " : "app",
                      ctx[0], ctx[1], ctx[2], ctx[3], ctx[4], ctx[5], ctx[6], ctx[7]);
        }
    }

    //
    // Memory-descriptor globals.
    //
    {
        static CONST UINT32 rvas[] = { 0x345850, 0x345858, 0x351860, 0x351868, 0x351870, 0x351874,
                                       0x313d20, 0x33de20, 0x351948 };
        for (UINT32 i = 0; i < RTL_NUMBER_OF(rvas); ++i)
        {
            if (SvmReadGuestQ(mac, base + rvas[i], &v))
            {
                LOG_ERROR("WL: [rva %x] = %016llx", rvas[i], v);
            }
        }
    }

    //
    // MmHeapBoundaries (rva 0x351950): LIST_ENTRY; node +0x20 start, +0x28 end.
    // For each heap region, log which of its pages are mapped.
    //
    head = base + 0x351950;
    if (SvmReadGuestQ(mac, head, &node) && SvmReadGuestQ(mac, head + 8, &v))
    {
        LOG_ERROR("WL: MmHeapBoundaries Flink %llx Blink %llx", node, v);
    }
    for (UINT32 i = 0; (i < 32) && (node != head); ++i)
    {
        if (ReadGuestVirtualAddress(mac, TRUE, node, q, sizeof(q), &errorInfo) == FALSE)
        {
            LOG_ERROR("WL: heap node %u at %llx NOT READABLE", i, node);
            SvmWalkGuestVa(mac, state->Cr3, node);
            break;
        }
        LOG_ERROR("WL: heap node %u at %llx: F %llx B %llx %llx %llx start %llx end %llx",
                  i, node, q[0], q[1], q[2], q[3], q[4], q[5]);
        if ((q[5] > q[4]) && ((q[5] - q[4]) <= 0x10000000))
        {
            SvmLogVaRuns(mac, state->Cr3, "heap", q[4], q[5]);
        }
        node = q[0];
    }

    //
    // Deep stack scan: return addresses into winload, and the images of other
    // code addresses (up to 4 distinct pages).
    //
    {
        UINT64 seen[4] = { 0 };
        UINT32 nseen = 0;

        for (UINT64 off = 0; off < 0x1000; off += 8)
        {
            if (SvmReadGuestQ(mac, state->Rsp + off, &v) == FALSE)
            {
                LOG_ERROR("WL: stack unreadable at +%llx", off);
                break;
            }
            if ((v > base + 0x1000) && (v < base + 0x2b3000))
            {
                LOG_ERROR("WL: stk +%03llx %llx rva %llx", off, v, v - base);
            }
            else if ((v >= 0x100000) && (v < 0x100000000ull) && (nseen < RTL_NUMBER_OF(seen)))
            {
                BOOLEAN dup = FALSE;
                UINT8 call[5];

                //
                // Only return addresses: preceded by CALL rel32 (E8).
                //
                if ((ReadGuestVirtualAddress(mac, TRUE, v - 5, call, sizeof(call), &errorInfo) == FALSE) ||
                    (call[0] != 0xe8))
                {
                    continue;
                }
                LOG_ERROR("WL: stk +%03llx %llx (outside winload)", off, v);

                for (UINT32 i = 0; i < nseen; ++i)
                {
                    dup |= ((seen[i] >> 20) == (v >> 20));
                }
                if (dup == FALSE)
                {
                    seen[nseen++] = v;
                    SvmLogImageOf(mac, v);
                }
            }
        }
    }

    //
    // Physical pages around the mapped neighbours of the fault, then the
    // whole firmware memory map.
    //
    LogFirmwareMemoryMap(0, 0);
}

/*!
    @brief Handles #VMEXIT due to #DF: logs the guest state and re-injects #DF.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
static
VOID
HandleSvmDoubleFault (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    UINT32 cpu;

    cpu = GuestContext->Contexts->ProcessorNumber;
    if ((cpu < SVM_TRACE_MAX_PROCESSORS) &&
        (g_SvmTraceDfCount[cpu]++ < SVM_TRACE_MAX_DF_LOGS))
    {
        LOG_ERROR("#DF on processor %u, EXITINTINFO %016llx",
                  cpu, GuestContext->Vmcb->ControlArea.ExitIntInfo);
        DumpVmcb(GuestContext->Vmcb);
        SvmDumpGuestDetails(GuestContext);
    }
    SvmInjectException(GuestContext->Vmcb, DoubleFault, TRUE, 0);
}

/*!
    @brief Handles #VMEXIT. This is the C-level entry point of the hypervisor
        on AMD SVM.

    @details This function is called by AsmSvmLaunch on #VMEXIT, with GIF=0. See
        HandleVmExit for the general description.

    @param[in,out] Stack - The pointer to the hypervisor stack containing the
        guest register values.

    @return TRUE when virtualization should continue and VMRUN should be
        executed. FALSE when it should end.
 */
_Must_inspect_result_
BOOLEAN
MV_ASMAPI
HandleSvmExit (
    _Inout_ SVM_INITIAL_HYPERVISOR_STACK* Stack
    )
{
    VMCB* vmcb;
    GUEST_CONTEXT guestContext;

    vmcb = Stack->HypervisorContext.GuestVmcb;

    guestContext.ContinueVm = TRUE;
    guestContext.Contexts = &Stack->HypervisorContext;
    guestContext.StackBasedRegisters = &Stack->GuestRegisters;
    guestContext.Vmcb = vmcb;

    //
    // RAX is saved in the VMCB, not on the stack. Copy it to the stack so that
    // handlers can access all GPRs in the same way.
    //
    Stack->GuestRegisters.Rax = vmcb->StateSaveArea.Rax;
    guestContext.VmcsBasedRegisters.Rflags.Flags = vmcb->StateSaveArea.Rflags;
    guestContext.VmcsBasedRegisters.Rsp = vmcb->StateSaveArea.Rsp;
    guestContext.VmcsBasedRegisters.Rip = vmcb->StateSaveArea.Rip;

    //
    // TLB flush, if requested, was done with the previous VMRUN.
    //
    vmcb->ControlArea.TlbControl = SVM_TLB_CONTROL_DO_NOTHING;

#if SVM_WATCHDOG
    SvmWatchdog(&guestContext);
#endif
    SvmTraceHeartbeat(&guestContext);

    switch (vmcb->ControlArea.ExitCode)
    {
    case SVM_EXIT_NMI:
        HandleSvmNmi(&guestContext);
        break;

    case SVM_EXIT_CPUID:
        HandleSvmCpuid(&guestContext);
        break;

    case SVM_EXIT_PAUSE:
        //
        // Intercepted only so that spinning processors cause #VMEXIT for the
        // heartbeat trace. Skip PAUSE.
        //
        SvmAdvanceGuestInstructionPointer(&guestContext);
        break;

    case SVM_EXIT_MSR:
        HandleSvmMsrAccess(&guestContext);
        break;

    case SVM_EXIT_VMMCALL:
        HandleSvmVmmcall(&guestContext);
        break;

    case SVM_EXIT_NPF:
        HandleSvmNestedPageFault(&guestContext);
        break;

    case SVM_EXIT_EXCEPTION_SX:
        HandleSvmSecurityException(&guestContext);
        break;

    case SVM_EXIT_INIT:
        HandleSvmInitSignal(&guestContext);
        break;

    case SVM_EXIT_EXCEPTION_DE:
        HandleSvmDivideError(&guestContext);
        break;

    case SVM_EXIT_EXCEPTION_DF:
        HandleSvmDoubleFault(&guestContext);
        break;

    case SVM_EXIT_VMRUN:
    case SVM_EXIT_VMLOAD:
    case SVM_EXIT_VMSAVE:
    case SVM_EXIT_STGI:
    case SVM_EXIT_CLGI:
    case SVM_EXIT_SKINIT:
        //
        // SVM is reported as unavailable. Act as such.
        //
        SvmInjectException(vmcb, InvalidOpcode, FALSE, 0);
        break;

    case SVM_EXIT_SHUTDOWN:
        //
        // The guest triple-faulted. The state is useful to diagnose the issue.
        //
        LOG_ERROR("The guest triple-faulted on processor %u",
                  Stack->HypervisorContext.ProcessorNumber);
        DumpVmcb(vmcb);
        SvmDumpGuestDetails(&guestContext);
        SvmDumpWinloadState(&guestContext);
        LOG_ERROR("Shutdown dump of processor %u complete.",
                  Stack->HypervisorContext.ProcessorNumber);
#if SVM_GDB_STUB
        {
            //
            // Only the first processor to triple-fault owns the serial port.
            //
            static volatile UINT32 gdbOwner;

            if (MV_INTERLOCKED_COMPARE_EXCHANGE(&gdbOwner, 1, 0) == 0)
            {
                GdbStubRun(&guestContext, 11, FALSE);
            }
        }
#endif
        LOG_ERROR("Halting processor %u.", Stack->HypervisorContext.ProcessorNumber);
        MV_PANIC();

    case SVM_EXIT_INVALID:
        //
        // VMRUN failed due to the invalid guest state. This can happen only on
        // the first VMRUN, from which we can recover by going back to the
        // context that attempted to launch the guest (see EnableHypervisor).
        //
        DumpVmcb(vmcb);
        LOG_ERROR("VMRUN failed on processor %u", Stack->HypervisorContext.ProcessorNumber);
        TerminateSvm(&guestContext, vmcb->StateSaveArea.Rip);
        break;

    default:
        DumpVmcb(vmcb);
        LOG_ERROR("Unhandled #VMEXIT %016llx", vmcb->ControlArea.ExitCode);
        MV_PANIC();
    }

    if (guestContext.ContinueVm != FALSE)
    {
        vmcb->StateSaveArea.Rax = Stack->GuestRegisters.Rax;
    }
    return guestContext.ContinueVm;
}
