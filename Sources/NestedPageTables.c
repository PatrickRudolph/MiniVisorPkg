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
// The maximum number of PML4 entries (512GB each) to populate. Covers 8TB.
//
#define NPT_MAX_PML4_ENTRIES 16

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
