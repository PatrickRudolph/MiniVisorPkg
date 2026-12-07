/*!
    @file Asm.h

    @brief MASM-written functions.

    @author Satoshi Tanda

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#pragma once
#include "Common.h"

#if defined(MV_PLATFORM_WINDOWS)
#include "Platform/Windows/WinAsm.h"
#else
#include "Platform/EFI/EfiAsm.h"
#endif

/*!
    @brief The entry point for the hypervisor.

    @details See Asm.asm.
 */
VOID
MV_ASMAPI
AsmHypervisorEntryPoint (
    );

/*!
    @brief Invalidates translations derived from EPT.

    @param[in] InvEptType - The type of invalidation.

    @param[in] InvEptDescriptor - The description of translations to invalidate.

    @return An appropriate VMX_RESULT value.
 */
VMX_RESULT
MV_ASMAPI
AsmInvept (
    _In_ INVEPT_TYPE InvEptType,
    _In_ CONST INVEPT_DESCRIPTOR* InvEptDescriptor
    );

/*!
    @brief Invalidates translations based on VPID.

    @param[in] InvVpidType - The type of invalidation.

    @param[in] InvVpidDescriptor - The description of translations to invalidate.

    @return An appropriate VMX_RESULT value.
 */
VMX_RESULT
MV_ASMAPI
AsmInvvpid (
    _In_ INVVPID_TYPE InvVpidType,
    _In_ CONST INVVPID_DESCRIPTOR* InvVpidDescriptor
    );

/*!
    @brief Reads the access rights byte of the segment.

    @details See: LAR-Load Access Rights Byte

    @param[in] SegmentSelector - The selector of the segment to read.

    @return The access rights byte of the segment, or 0 on failure.
 */
UINT32
MV_ASMAPI
AsmLoadAccessRightsByte (
    _In_ UINT16 SegmentSelector
    );

/*!
    @brief Issues hypercall.

    @param[in] HyperCallNumber - The hypercall number.

    @param[in] Parameter1 - The arbitrary 64bit parameter 1.

    @param[in] Parameter2 - The arbitrary 64bit parameter 2.

    @param[in] Parameter3 - The arbitrary 64bit parameter 3.

    @return The 64bit return value. Meaning is depends on HyperCallNumber.
 */
UINT64
MV_ASMAPI
AsmVmxCall (
    _In_ UINT64 HyperCallNumber,
    _In_ UINT64 Parameter1,
    _In_ UINT64 Parameter2,
    _In_ UINT64 Parameter3
    );

/*!
    @brief Issues hypercall with VMMCALL (AMD).

    @param[in] HyperCallNumber - The hypercall number.

    @param[in] Parameter1 - The arbitrary 64bit parameter 1.

    @param[in] Parameter2 - The arbitrary 64bit parameter 2.

    @param[in] Parameter3 - The arbitrary 64bit parameter 3.

    @return The 64bit return value. Meaning is depends on HyperCallNumber.
 */
UINT64
MV_ASMAPI
AsmVmmCall (
    _In_ UINT64 HyperCallNumber,
    _In_ UINT64 Parameter1,
    _In_ UINT64 Parameter2,
    _In_ UINT64 Parameter3
    );

/*!
    @brief Starts the guest with AMD SVM and runs the VMRUN loop.

    @details This function sets the guest RIP and RSP in the VMCB so that the
        guest starts by returning from this function with all non-volatile
        registers preserved. This function returns either as the guest after
        successful VMRUN, or after VMRUN failed. The caller must check which is
        the case. See Asm.nasm.

    @param[in] HostStackPointer - The host stack pointer. Must point to the
        HYPERVISOR_CONTEXT at the top of the hypervisor stack.

    @param[in,out] GuestVmcb - The virtual address of the guest VMCB.
 */
VOID
MV_ASMAPI
AsmSvmLaunch (
    _In_ UINT64 HostStackPointer,
    _Inout_ VOID* GuestVmcb
    );

/*!
    @brief Returns the return address from this function.

    @return The return address from this function.
 */
UINT64
MV_ASMAPI
AsmGetCurrentInstructionPointer (
    );

/*!
    @brief Returns the current value of RSP.

    @return The current value of RSP.
 */
UINT64
MV_ASMAPI
AsmGetCurrentStackPointer (
    );

/*!
    @brief Executes WRMSR and recovers from #GP.

    @param[in] Msr - The MSR to write.

    @param[in] Value - The value to write.

    @return 0 on success, 1 when WRMSR caused #GP.
 */
UINT64
MV_ASMAPI
AsmWriteMsrSafe (
    _In_ UINT32 Msr,
    _In_ UINT64 Value
    );

//
// The WRMSR instruction in AsmWriteMsrSafe, and where to resume on #GP.
//
VOID
MV_ASMAPI
AsmWriteMsrSafeWrmsr (
    VOID
    );

VOID
MV_ASMAPI
AsmWriteMsrSafeRecovery (
    VOID
    );
