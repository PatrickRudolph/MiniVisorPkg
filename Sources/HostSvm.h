/*!
    @file HostSvm.h

    @brief Functions for #VMEXIT handling on AMD SVM.

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#pragma once
#include "Common.h"
#include "HostUtils.h"
#include "Svm.h"

/*!
    @brief Handles hypercall for uninstalling the hypervisor on AMD SVM.

    @param[in,out] GuestContext - The pointer to the guest context.
 */
VOID
HandleSvmVmcallUninstall (
    _Inout_ GUEST_CONTEXT* GuestContext
    );

/*!
    @brief Updates the MSR permission map as specified.

    @param[in,out] PermissionMap - The pointer to the MSR permission map.

    @param[in] Msr - The MSR to change configurations. Must be in one of the
        ranges the MSR permission map covers.

    @param[in] InterOperation - The type of operation to change configurations.

    @param[in] Intercept - TRUE if the hypervisor should intercept the specified
        type of access.
 */
VOID
UpdateMsrPermissionMap (
    _Inout_ SVM_MSR_PERMISSION_MAP* PermissionMap,
    _In_ IA32_MSR_ADDRESS Msr,
    _In_ OPERATION_TYPE InterOperation,
    _In_ BOOLEAN Intercept
    );

/*!
    @brief Checks whether the MSR is one of the MTRRs.

    @param[in] Msr - The MSR to check.

    @return TRUE if the MSR is one of the MTRRs.
 */
BOOLEAN
IsMtrrMsr (
    _In_ IA32_MSR_ADDRESS Msr
    );

/*!
    @brief Returns the APIC ID of the current processor.

    @return The APIC ID of the current processor.
 */
UINT32
GetCurrentApicId (
    );

/*!
    @brief Checks whether the MSR write should be traced: TRUE unless the MSR
        is loaded from the VMCB on VMRUN or is too noisy.

    @param[in] Msr - The MSR to check.

    @return TRUE if writes to the MSR should be intercepted and logged.
 */
BOOLEAN
IsSvmTracedMsrWrite (
    _In_ IA32_MSR_ADDRESS Msr
    );
