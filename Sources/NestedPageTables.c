/*!
    @file NestedPageTables.c

    @brief Functions for AMD nested page tables (NPT) handling.

    @details NPT uses the same format as the regular 4-level paging structures.
        Unlike EPT, NPT does not have to replicate MTRR memory types: with the
        PAT index 0 (write-back with the default PAT) in nested entries, the
        effective memory type is determined by the guest memory type and the
        host MTRRs. This allows us to map the physical address space with 1GB
        pages.

        Only the xAPIC MMIO page is mapped with a 4KB page and write-protected,
        so that writes to the interrupt command register (ICR) can be intercepted
        for INIT-SIPI-SIPI emulation. See HostSvm.c.

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#include "Svm.h"
#include "MemoryManager.h"
#include "Platform.h"
#include "Logger.h"

#define NPT_PRESENT         (1ull << 0)
#define NPT_WRITE           (1ull << 1)
#define NPT_USER            (1ull << 2)
#define NPT_LARGE_PAGE      (1ull << 7)
#define NPT_PFN_MASK        0x000ffffffffff000ull
#define NPT_ENTRY_COUNT     512

//
// Nested page table walks are always treated as user accesses, so the U/S bit
// must be set on all levels.
// See: 15.25.5 Nested Table Walk
//
#define NPT_DEFAULT_FLAGS   (NPT_PRESENT | NPT_WRITE | NPT_USER)

//
// The maximum number of PML4 entries (512GB each) to populate. Covers the full
// 48-bit physical address space: 64-bit PCI BARs can sit near the top (64TB+).
//
#define NPT_MAX_PML4_ENTRIES 512

/*!
    @brief Frees the table and all subtables recursively.

    @param[in] Table - The table to free.

    @param[in] Level - The level of the table. 4 for PML4, 1 for PT.
 */
static
VOID
FreeNptTable (
    _In_ UINT64* Table,
    _In_ UINT32 Level
    )
{
    if (Level > 1)
    {
        for (UINT32 i = 0; i < NPT_ENTRY_COUNT; ++i)
        {
            UINT64 entry;

            entry = Table[i];
            if (((entry & NPT_PRESENT) == 0) ||
                ((entry & NPT_LARGE_PAGE) != 0))
            {
                continue;
            }
            FreeNptTable(GetVirtualAddress(entry & NPT_PFN_MASK), Level - 1);
        }
    }
    MmFreePages(Table);
}

/*!
    @brief Allocates a table and fills it with large page entries, mapping
        contiguous physical memory starting at BaseAddress.

    @param[in] BaseAddress - The physical address the first entry maps.

    @param[in] EntrySize - The size each entry maps. 2MB or 4KB.

    @return The allocated table, or NULL on failure.
 */
static
UINT64*
AllocateFilledTable (
    _In_ UINT64 BaseAddress,
    _In_ UINT64 EntrySize
    )
{
    UINT64* table;
    UINT64 flags;

    table = MmAllocatePages(1);
    if (table == NULL)
    {
        return NULL;
    }

    flags = NPT_DEFAULT_FLAGS;
    if (EntrySize != PAGE_SIZE)
    {
        flags |= NPT_LARGE_PAGE;
    }

    for (UINT32 i = 0; i < NPT_ENTRY_COUNT; ++i)
    {
        table[i] = (BaseAddress + (i * EntrySize)) | flags;
    }
    return table;
}

/*!
    @brief Splits the large pages mapping the range down to 4KB pages and
        write-protects the 4KB pages.

    @param[in] Pml4 - The PML4 of the nested page tables.

    @param[in] Base - The physical address of the range.

    @param[in] Size - The size of the range in bytes.

    @return MV_STATUS_SUCCESS on success; otherwise, an appropriate error code.
 */
static
MV_STATUS
WriteProtectRange4K (
    _In_ UINT64* Pml4,
    _In_ UINT64 Base,
    _In_ UINT64 Size
    )
{
    static CONST UINT64 oneGigabyte = (1ull << 30);
    static CONST UINT64 twoMegabytes = (1ull << 21);

    for (UINT64 pa = (Base & ~(PAGE_SIZE - 1)); pa < (Base + Size); pa += PAGE_SIZE)
    {
        UINT64* pdpt;
        UINT64* pd;
        UINT64* pt;
        UINT32 pml4Index = (UINT32)((pa >> 39) & (NPT_ENTRY_COUNT - 1));
        UINT32 pdptIndex = (UINT32)((pa >> 30) & (NPT_ENTRY_COUNT - 1));
        UINT32 pdIndex = (UINT32)((pa >> 21) & (NPT_ENTRY_COUNT - 1));
        UINT32 ptIndex = (UINT32)((pa >> 12) & (NPT_ENTRY_COUNT - 1));

        if ((Pml4[pml4Index] & NPT_PRESENT) == 0)
        {
            return MV_STATUS_UNSUCCESSFUL;
        }
        pdpt = GetVirtualAddress(Pml4[pml4Index] & NPT_PFN_MASK);

        if ((pdpt[pdptIndex] & NPT_LARGE_PAGE) != 0)
        {
            pd = AllocateFilledTable(pa & ~(oneGigabyte - 1), twoMegabytes);
            if (pd == NULL)
            {
                return MV_STATUS_INSUFFICIENT_RESOURCES;
            }
            pdpt[pdptIndex] = GetPhysicalAddress(pd) | NPT_DEFAULT_FLAGS;
        }
        pd = GetVirtualAddress(pdpt[pdptIndex] & NPT_PFN_MASK);

        if ((pd[pdIndex] & NPT_LARGE_PAGE) != 0)
        {
            pt = AllocateFilledTable(pa & ~(twoMegabytes - 1), PAGE_SIZE);
            if (pt == NULL)
            {
                return MV_STATUS_INSUFFICIENT_RESOURCES;
            }
            pd[pdIndex] = GetPhysicalAddress(pt) | NPT_DEFAULT_FLAGS;
        }
        pt = GetVirtualAddress(pd[pdIndex] & NPT_PFN_MASK);

        pt[ptIndex] &= ~NPT_WRITE;
    }
    return MV_STATUS_SUCCESS;
}

_Use_decl_annotations_
UINT64*
NptGetLeafEntry (
    SVM_SHARED_CONTEXT* SvmContext,
    UINT64 PhysicalAddress
    )
{
    UINT64* table;
    UINT64* entry;

    table = SvmContext->NptPml4;
    for (UINT32 shift = 39; ; shift -= 9)
    {
        entry = &table[(PhysicalAddress >> shift) & (NPT_ENTRY_COUNT - 1)];
        if ((*entry & NPT_PRESENT) == 0)
        {
            return NULL;
        }
        if ((shift == 12) || ((shift != 39) && ((*entry & NPT_LARGE_PAGE) != 0)))
        {
            return entry;
        }
        table = GetVirtualAddress(*entry & NPT_PFN_MASK);
    }
}

_Use_decl_annotations_
MV_STATUS
InitializeNestedPageTables (
    SVM_SHARED_CONTEXT* SvmContext
    )
{
    static CONST UINT64 oneGigabyte = (1ull << 30);
    static CONST UINT64 twoMegabytes = (1ull << 21);

    MV_STATUS status;
    UINT64* pml4;
    UINT64* pd;
    UINT64* pt;
    int registers[4];
    UINT32 physicalAddressBits;
    UINT32 pml4EntryCount;
    UINT64 apicBase;
    ADDRESS_TRANSLATION_HELPER apicIndex;

    pml4 = MmAllocatePages(1);
    if (pml4 == NULL)
    {
        status = MV_STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    //
    // Determine how many 512GB ranges should be mapped based on the physical
    // address width of the processor.
    //
    __cpuid(registers, CPUID_SVM_ADDRESS_SIZES);
    physicalAddressBits = ((UINT32)registers[0] & 0xff);
    if (physicalAddressBits <= 39)
    {
        pml4EntryCount = 1;
    }
    else
    {
        pml4EntryCount = (UINT32)MV_MIN(1ull << (physicalAddressBits - 39),
                                        NPT_MAX_PML4_ENTRIES);
    }

    //
    // Build the identity mapping with 1GB pages.
    //
    for (UINT32 pml4Index = 0; pml4Index < pml4EntryCount; ++pml4Index)
    {
        UINT64* pdpt;

        pdpt = AllocateFilledTable((UINT64)pml4Index << 39, oneGigabyte);
        if (pdpt == NULL)
        {
            status = MV_STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        pml4[pml4Index] = GetPhysicalAddress(pdpt) | NPT_DEFAULT_FLAGS;
    }

    //
    // Split the 1GB page and then the 2MB page that contain the xAPIC MMIO page,
    // and write-protect the 4KB page.
    //
    apicBase = SvmContext->ApicBasePa;
    apicIndex.AsUInt64 = apicBase;
    if (apicIndex.AsIndex.Pml4 < pml4EntryCount)
    {
        UINT64* pdpt;

        pdpt = GetVirtualAddress(pml4[apicIndex.AsIndex.Pml4] & NPT_PFN_MASK);

        pd = AllocateFilledTable(apicBase & ~(oneGigabyte - 1), twoMegabytes);
        if (pd == NULL)
        {
            status = MV_STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        pdpt[apicIndex.AsIndex.Pdpt] = GetPhysicalAddress(pd) | NPT_DEFAULT_FLAGS;

        pt = AllocateFilledTable(apicBase & ~(twoMegabytes - 1), PAGE_SIZE);
        if (pt == NULL)
        {
            status = MV_STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        pd[apicIndex.AsIndex.Pd] = GetPhysicalAddress(pt) | NPT_DEFAULT_FLAGS;

        pt[apicIndex.AsIndex.Pt] &= ~NPT_WRITE;
    }
    else
    {
        LOG_WARNING("APIC base %016llx is outside the NPT range.", apicBase);
    }

    //
    // Write-protect the 2MB pages of ECAM to trace PCI config space writes.
    // Only the part within the 1GB page that contains the ECAM base is covered.
    //
    if (SvmContext->EcamSize != 0)
    {
        ADDRESS_TRANSLATION_HELPER ecamIndex;
        UINT64 ecamBase, ecamEnd, oneGigabyteEnd;

        ecamBase = SvmContext->EcamBasePa & ~(twoMegabytes - 1);
        ecamEnd = SvmContext->EcamBasePa + SvmContext->EcamSize;
        oneGigabyteEnd = (ecamBase & ~(oneGigabyte - 1)) + oneGigabyte;
        if (ecamEnd > oneGigabyteEnd)
        {
            LOG_WARNING("ECAM %016llx-%016llx spans 1GB pages, tracing up to %016llx.",
                        ecamBase, ecamEnd, oneGigabyteEnd);
            ecamEnd = oneGigabyteEnd;
        }

        ecamIndex.AsUInt64 = ecamBase;
        if (ecamIndex.AsIndex.Pml4 < pml4EntryCount)
        {
            UINT64* pdpt;
            UINT64 pdptEntry;

            pdpt = GetVirtualAddress(pml4[ecamIndex.AsIndex.Pml4] & NPT_PFN_MASK);
            pdptEntry = pdpt[ecamIndex.AsIndex.Pdpt];
            if ((pdptEntry & NPT_LARGE_PAGE) != 0)
            {
                pd = AllocateFilledTable(ecamBase & ~(oneGigabyte - 1), twoMegabytes);
                if (pd == NULL)
                {
                    status = MV_STATUS_INSUFFICIENT_RESOURCES;
                    goto Exit;
                }
                pdpt[ecamIndex.AsIndex.Pdpt] = GetPhysicalAddress(pd) | NPT_DEFAULT_FLAGS;
            }
            else
            {
                pd = GetVirtualAddress(pdptEntry & NPT_PFN_MASK);
            }

            for (UINT64 pa = ecamBase; pa < ecamEnd; pa += twoMegabytes)
            {
                UINT32 index = (UINT32)((pa >> 21) & (NPT_ENTRY_COUNT - 1));

                if ((pd[index] & NPT_LARGE_PAGE) != 0)
                {
                    pd[index] &= ~NPT_WRITE;
                }
            }
            SvmContext->EcamPd = pd;
            SvmContext->EcamSize = ecamEnd - SvmContext->EcamBasePa;
            LOG_INFO("Write-protected ECAM %016llx-%016llx.", ecamBase, ecamEnd);
        }
        else
        {
            SvmContext->EcamSize = 0;
        }
    }

    //
    // Write-protect the MMIO ranges to trace device register writes.
    //
    for (UINT32 i = 0; i < SvmContext->MmioTraceCount; ++i)
    {
        status = WriteProtectRange4K(pml4,
                                     SvmContext->MmioTraceBase[i],
                                     SvmContext->MmioTraceSize[i]);
        if (MV_ERROR(status))
        {
            goto Exit;
        }
        LOG_INFO("Write-protected MMIO %a %016llx-%016llx.",
                 SvmContext->MmioTraceName[i],
                 SvmContext->MmioTraceBase[i],
                 SvmContext->MmioTraceBase[i] + SvmContext->MmioTraceSize[i]);
    }

    SvmContext->NptPml4 = pml4;
    SvmContext->NptPml4Pa = GetPhysicalAddress(pml4);
    status = MV_STATUS_SUCCESS;

Exit:
    if (MV_ERROR(status))
    {
        if (pml4 != NULL)
        {
            FreeNptTable(pml4, 4);
        }
    }
    return status;
}

_Use_decl_annotations_
VOID
CleanupNestedPageTables (
    SVM_SHARED_CONTEXT* SvmContext
    )
{
    if (SvmContext->NptPml4 != NULL)
    {
        FreeNptTable(SvmContext->NptPml4, 4);
        SvmContext->NptPml4 = NULL;
        SvmContext->NptPml4Pa = 0;
    }
}
