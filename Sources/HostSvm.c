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
            // Report the greatest microcode patch level to prevent the guest
            // from attempting to update microcode. See HandleMsrAccess for the
            // same treatment on Intel processors.
            //
            value = MAXUINT32;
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
        case SVM_MSR_PATCH_LOADER:
            //
            // Ignore. SVM is reported as unavailable, and microcode update is
            // not allowed.
            //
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
            __writemsr(msr, value);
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

    @details Supports MOV r/m32, r32 (89 /r), MOV r/m32, imm32 (C7 /0) and XCHG
        r/m32, r32 (87 /r), which are the forms used to write APIC registers.

    @param[in,out] GuestContext - The pointer to the guest context.

    @param[in] Bytes - The instruction bytes.

    @param[in] ByteCount - The number of valid bytes in Bytes.

    @param[out] InstructionLength - The length of the instruction.

    @param[out] Value - The value written to the memory.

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
    _Out_ UINT32* Value,
    _Out_ UINT64** XchgRegister
    )
{
    CONST VMCB_STATE_SAVE_AREA* state;
    BOOLEAN longMode;
    BOOLEAN operandSize16, addressSize16;
    UINT32 i;
    UINT8 rex, opcode, modRm, mod, reg, rm;

    *InstructionLength = 0;
    *Value = 0;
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

    if (((opcode != 0x89) && (opcode != 0xc7) && (opcode != 0x87)) ||
        (mod == 3) ||
        ((opcode == 0xc7) && (reg != 0)))
    {
        return FALSE;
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

    if (opcode == 0xc7)
    {
        UINT32 immediateSize;

        immediateSize = (operandSize16 != FALSE) ? 2 : 4;
        if ((i + immediateSize) > ByteCount)
        {
            return FALSE;
        }
        *Value = Bytes[i] | ((UINT32)Bytes[i + 1] << 8);
        if (immediateSize == 4)
        {
            *Value |= ((UINT32)Bytes[i + 2] << 16) | ((UINT32)Bytes[i + 3] << 24);
        }
        i += immediateSize;
    }
    else
    {
        UINT64* sourceRegister;

        if (i > ByteCount)
        {
            return FALSE;
        }
        sourceRegister = SvmSelectEffectiveRegister(GuestContext,
                                                    reg | (BooleanFlagOn(rex, 0x4) ? 8 : 0));
        *Value = (UINT32)*sourceRegister;
        if (operandSize16 != FALSE)
        {
            *Value &= MAXUINT16;
        }
        if (opcode == 0x87)
        {
            *XchgRegister = sourceRegister;
        }
    }

    *InstructionLength = i;
    return TRUE;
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
    UINT32 value;
    UINT64* xchgRegister;
    volatile UINT32* apicRegister;
    volatile UINT32* apicPage;

    vmcb = GuestContext->Vmcb;

    //
    // Get the instruction bytes. With decode assists, the processor provides
    // them. Otherwise, read them from guest memory.
    //
    if ((GetSvmContext(GuestContext)->DecodeAssists != FALSE) &&
        (vmcb->ControlArea.NumOfBytesFetched != 0))
    {
        byteCount = MV_MIN(vmcb->ControlArea.NumOfBytesFetched, sizeof(bytes));
        RtlCopyMemory(bytes, vmcb->ControlArea.GuestInstructionBytes, byteCount);
    }
    else
    {
        UINT64 linearAddress;
        MEMORY_ACCESS_ERROR_INFORMATION errorInfo;

        linearAddress = vmcb->StateSaveArea.Cs.Base + vmcb->StateSaveArea.Rip;
        if (!BooleanFlagOn(vmcb->StateSaveArea.Cr0, CR0_PAGING_ENABLE_FLAG))
        {
            byteCount = sizeof(bytes);
            RtlCopyMemory(bytes, GetVirtualAddress(linearAddress), byteCount);
        }
        else
        {
            //
            // Read up to the page boundary first, as the next page may not be
            // mapped. Then try to read the rest.
            //
            byteCount = (UINT32)MV_MIN(sizeof(bytes), PAGE_SIZE - (linearAddress & PAGE_MASK));
            if (ReadGuestVirtualAddress(GuestContext->Contexts->MemoryAccessContext,
                                        TRUE,
                                        linearAddress,
                                        bytes,
                                        byteCount,
                                        &errorInfo) == FALSE)
            {
                byteCount = 0;
            }
            else if ((byteCount < sizeof(bytes)) &&
                     (ReadGuestVirtualAddress(GuestContext->Contexts->MemoryAccessContext,
                                              TRUE,
                                              linearAddress + byteCount,
                                              bytes + byteCount,
                                              sizeof(bytes) - byteCount,
                                              &errorInfo) != FALSE))
            {
                byteCount = sizeof(bytes);
            }
        }
    }

    if (DecodeMemoryWrite(GuestContext, bytes, byteCount, &length, &value, &xchgRegister) == FALSE)
    {
        DumpVmcb(vmcb);
        LOG_ERROR("Unsupported instruction writing to APIC %016llx (%u bytes): "
                  "%02x %02x %02x %02x %02x %02x %02x %02x",
                  GuestPhysicalAddress, byteCount,
                  bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5], bytes[6], bytes[7]);
        MV_PANIC();
    }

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
    }
    else
    {
        SvmInjectException(GuestContext->Vmcb, DivideError, FALSE, 0);
    }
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


    switch (vmcb->ControlArea.ExitCode)
    {
    case SVM_EXIT_CPUID:
        HandleSvmCpuid(&guestContext);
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
        DumpVmcb(vmcb);
        LOG_ERROR("The guest triple-faulted on processor %u",
                  Stack->HypervisorContext.ProcessorNumber);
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
