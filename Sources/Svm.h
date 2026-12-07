/*!
    @file Svm.h

    @brief AMD SVM (AMD-V) definitions and the SVM specific contexts.

    @details Definitions are based on the AMD64 Architecture Programmer's Manual
        Volume 2: System Programming, chapter 15 "Secure Virtual Machine" and
        Appendix B "Layout of VMCB".

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#pragma once
#include "Common.h"

//
// CPUID leaves and bits.
//
#define CPUID_SVM_EXTENDED_FEATURES             ((UINT32)0x80000001)
#define CPUID_SVM_EXTENDED_FEATURES_ECX_SVM     (1u << 2)
#define CPUID_SVM_EXTENDED_FEATURES_EDX_PAGE1GB (1u << 26)
#define CPUID_SVM_ADDRESS_SIZES                 ((UINT32)0x80000008)
#define CPUID_SVM_FEATURES                      ((UINT32)0x8000000A)
#define CPUID_SVM_FEATURES_EDX_NP               (1u << 0)
#define CPUID_SVM_FEATURES_EDX_NRIPS            (1u << 3)
#define CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID    (1u << 6)
#define CPUID_SVM_FEATURES_EDX_DECODE_ASSISTS   (1u << 7)
#define CPUID_FEATURE_ECX_HYPERVISOR            (1u << 31)

//
// MSRs.
//
#define SVM_MSR_EFER                ((IA32_MSR_ADDRESS)0xC0000080)
#define SVM_MSR_VM_CR               ((IA32_MSR_ADDRESS)0xC0010114)
#define SVM_MSR_VM_HSAVE_PA         ((IA32_MSR_ADDRESS)0xC0010117)
#define SVM_MSR_PATCH_LEVEL         ((IA32_MSR_ADDRESS)0x0000008B)
#define SVM_MSR_PATCH_LOADER        ((IA32_MSR_ADDRESS)0xC0010020)
#define SVM_MSR_X2APIC_ICR          ((IA32_MSR_ADDRESS)0x00000830)
#define SVM_MMIO_TRACE_MAX              4
#define SVM_MSR_MMIO_CFG_BASE           0xc0010058
#define SVM_MSR_X2APIC_EOI          ((IA32_MSR_ADDRESS)0x0000080B)
#define SVM_MSR_MTRR_DEF_TYPE       ((IA32_MSR_ADDRESS)0x000002FF)

#define SVM_EFER_LMA                (1ull << 10)
#define SVM_EFER_NXE                (1ull << 11)
#define SVM_EFER_SVME               (1ull << 12)

#define SVM_VM_CR_R_INIT            (1ull << 1)
#define SVM_VM_CR_LOCK              (1ull << 3)
#define SVM_VM_CR_SVMDIS            (1ull << 4)

//
// Intercept bits in the VMCB control area.
//
#define SVM_INTERCEPT_MISC1_NMI         (1u << 1)
#define SVM_INTERCEPT_MISC1_INIT        (1u << 3)
#define SVM_INTERCEPT_MISC1_CPUID       (1u << 18)
#define SVM_INTERCEPT_MISC1_PAUSE       (1u << 23)
#define SVM_INTERCEPT_MISC1_MSR_PROT    (1u << 28)
#define SVM_INTERCEPT_MISC1_SHUTDOWN    (1u << 31)

#define SVM_INTERCEPT_MISC2_VMRUN       (1u << 0)
#define SVM_INTERCEPT_MISC2_VMMCALL     (1u << 1)
#define SVM_INTERCEPT_MISC2_VMLOAD      (1u << 2)
#define SVM_INTERCEPT_MISC2_VMSAVE      (1u << 3)
#define SVM_INTERCEPT_MISC2_STGI        (1u << 4)
#define SVM_INTERCEPT_MISC2_CLGI        (1u << 5)
#define SVM_INTERCEPT_MISC2_SKINIT      (1u << 6)

#define SVM_NP_ENABLE                   (1ull << 0)

//
// TLB control values.
//
#define SVM_TLB_CONTROL_DO_NOTHING      0
#define SVM_TLB_CONTROL_FLUSH_ALL       1
#define SVM_TLB_CONTROL_FLUSH_GUEST     3

//
// #VMEXIT codes.
//
#define SVM_EXIT_EXCEPTION_BASE         0x40
#define SVM_EXIT_EXCEPTION_DE           (SVM_EXIT_EXCEPTION_BASE + 0)
#define SVM_EXIT_EXCEPTION_DF           (SVM_EXIT_EXCEPTION_BASE + 8)
#define SVM_EXIT_EXCEPTION_SX           (SVM_EXIT_EXCEPTION_BASE + 30)
#define SVM_EXIT_NMI                    0x61
#define SVM_EXIT_INIT                   0x63
#define SVM_EXIT_CPUID                  0x72
#define SVM_EXIT_PAUSE                  0x77
#define SVM_EXIT_MSR                    0x7C
#define SVM_EXIT_SHUTDOWN               0x7F
#define SVM_EXIT_VMRUN                  0x80
#define SVM_EXIT_VMMCALL                0x81
#define SVM_EXIT_VMLOAD                 0x82
#define SVM_EXIT_VMSAVE                 0x83
#define SVM_EXIT_STGI                   0x84
#define SVM_EXIT_CLGI                   0x85
#define SVM_EXIT_SKINIT                 0x86
#define SVM_EXIT_NPF                    0x400
#define SVM_EXIT_INVALID                ((UINT64)-1)

//
// The error code of #SX when it is caused by INIT redirection.
//
#define SVM_SX_ERROR_CODE_INIT          1

//
// The EXITINFO1 bits of #NPF (the same as the #PF error code).
//
#define SVM_NPF_INFO1_PRESENT           (1ull << 0)
#define SVM_NPF_INFO1_WRITE             (1ull << 1)

//
// The event injection field.
//
#define SVM_EVENT_TYPE_INTR             0
#define SVM_EVENT_TYPE_NMI              2
#define SVM_EVENT_TYPE_EXCEPTION        3
#define SVM_EVENT_TYPE_SOFT_INT         4

#define SVM_EVENT_INJECTION(Vector, Type, ErrorCodeValid, ErrorCode) \
    (((UINT64)(Vector) & 0xff) | \
     (((UINT64)(Type) & 0x7) << 8) | \
     ((UINT64)((ErrorCodeValid) ? 1 : 0) << 11) | \
     (1ull << 31) | \
     ((UINT64)(UINT32)(ErrorCode) << 32))

//
// The segment register format in the VMCB state save area. Attrib is a
// compressed form of the descriptor access rights: bits 7:0 are descriptor bits
// 47:40 (type, S, DPL, P), and bits 11:8 are descriptor bits 55:52 (AVL, L,
// D/B, G).
//
typedef struct _VMCB_SEGMENT
{
    UINT16 Selector;
    UINT16 Attrib;
    UINT32 Limit;
    UINT64 Base;
} VMCB_SEGMENT;
C_ASSERT(sizeof(VMCB_SEGMENT) == 16);

//
// Table B-1. VMCB Layout, Control Area
//
typedef struct _VMCB_CONTROL_AREA
{
    UINT16 InterceptCrRead;             // +0x000
    UINT16 InterceptCrWrite;            // +0x002
    UINT16 InterceptDrRead;             // +0x004
    UINT16 InterceptDrWrite;            // +0x006
    UINT32 InterceptException;          // +0x008
    UINT32 InterceptMisc1;              // +0x00C
    UINT32 InterceptMisc2;              // +0x010
    UINT32 InterceptMisc3;              // +0x014
    UINT8 Reserved1[0x03C - 0x018];     // +0x018
    UINT16 PauseFilterThreshold;        // +0x03C
    UINT16 PauseFilterCount;            // +0x03E
    UINT64 IopmBasePa;                  // +0x040
    UINT64 MsrpmBasePa;                 // +0x048
    UINT64 TscOffset;                   // +0x050
    UINT32 GuestAsid;                   // +0x058
    UINT8 TlbControl;                   // +0x05C
    UINT8 Reserved2[3];                 // +0x05D
    UINT64 VIntr;                       // +0x060
    UINT64 InterruptShadow;             // +0x068
    UINT64 ExitCode;                    // +0x070
    UINT64 ExitInfo1;                   // +0x078
    UINT64 ExitInfo2;                   // +0x080
    UINT64 ExitIntInfo;                 // +0x088
    UINT64 NpEnable;                    // +0x090
    UINT64 AvicApicBar;                 // +0x098
    UINT64 GhcbPa;                      // +0x0A0
    UINT64 EventInj;                    // +0x0A8
    UINT64 NCr3;                        // +0x0B0
    UINT64 LbrVirtualizationEnable;     // +0x0B8
    UINT64 VmcbClean;                   // +0x0C0
    UINT64 NRip;                        // +0x0C8
    UINT8 NumOfBytesFetched;            // +0x0D0
    UINT8 GuestInstructionBytes[15];    // +0x0D1
    UINT8 Reserved3[0x400 - 0x0E0];     // +0x0E0
} VMCB_CONTROL_AREA;
C_ASSERT(sizeof(VMCB_CONTROL_AREA) == 0x400);

//
// Table B-2. VMCB Layout, State Save Area
//
typedef struct _VMCB_STATE_SAVE_AREA
{
    VMCB_SEGMENT Es;                    // +0x000
    VMCB_SEGMENT Cs;                    // +0x010
    VMCB_SEGMENT Ss;                    // +0x020
    VMCB_SEGMENT Ds;                    // +0x030
    VMCB_SEGMENT Fs;                    // +0x040
    VMCB_SEGMENT Gs;                    // +0x050
    VMCB_SEGMENT Gdtr;                  // +0x060
    VMCB_SEGMENT Ldtr;                  // +0x070
    VMCB_SEGMENT Idtr;                  // +0x080
    VMCB_SEGMENT Tr;                    // +0x090
    UINT8 Reserved1[0x0CB - 0x0A0];     // +0x0A0
    UINT8 Cpl;                          // +0x0CB
    UINT32 Reserved2;                   // +0x0CC
    UINT64 Efer;                        // +0x0D0
    UINT8 Reserved3[0x148 - 0x0D8];     // +0x0D8
    UINT64 Cr4;                         // +0x148
    UINT64 Cr3;                         // +0x150
    UINT64 Cr0;                         // +0x158
    UINT64 Dr7;                         // +0x160
    UINT64 Dr6;                         // +0x168
    UINT64 Rflags;                      // +0x170
    UINT64 Rip;                         // +0x178
    UINT8 Reserved4[0x1D8 - 0x180];     // +0x180
    UINT64 Rsp;                         // +0x1D8
    UINT64 SCet;                        // +0x1E0
    UINT64 Ssp;                         // +0x1E8
    UINT64 IsstAddr;                    // +0x1F0
    UINT64 Rax;                         // +0x1F8
    UINT64 Star;                        // +0x200
    UINT64 LStar;                       // +0x208
    UINT64 CStar;                       // +0x210
    UINT64 SfMask;                      // +0x218
    UINT64 KernelGsBase;                // +0x220
    UINT64 SysenterCs;                  // +0x228
    UINT64 SysenterEsp;                 // +0x230
    UINT64 SysenterEip;                 // +0x238
    UINT64 Cr2;                         // +0x240
    UINT8 Reserved5[0x268 - 0x248];     // +0x248
    UINT64 GPat;                        // +0x268
    UINT64 DbgCtl;                      // +0x270
    UINT64 BrFrom;                      // +0x278
    UINT64 BrTo;                        // +0x280
    UINT64 LastExcepFrom;               // +0x288
    UINT64 LastExcepTo;                 // +0x290
} VMCB_STATE_SAVE_AREA;
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Cpl) == 0x0CB);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Efer) == 0x0D0);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Cr4) == 0x148);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Rip) == 0x178);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Rsp) == 0x1D8);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Rax) == 0x1F8);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, Cr2) == 0x240);
C_ASSERT(OFFSET_OF(VMCB_STATE_SAVE_AREA, GPat) == 0x268);

//
// The virtual machine control block. 4KB, page aligned.
//
typedef struct _VMCB
{
    VMCB_CONTROL_AREA ControlArea;
    VMCB_STATE_SAVE_AREA StateSaveArea;
    UINT8 Reserved[PAGE_SIZE - sizeof(VMCB_CONTROL_AREA) - sizeof(VMCB_STATE_SAVE_AREA)];
} VMCB;
C_ASSERT(sizeof(VMCB) == PAGE_SIZE);

//
// The MSR permission map. 2 bits (read, write) per MSR for three ranges of MSRs.
// See: 15.11 MSR Intercepts
//
typedef struct _SVM_MSR_PERMISSION_MAP
{
    UINT8 Range0[0x800];    // 0000_0000h - 0000_1FFFh
    UINT8 Range1[0x800];    // C000_0000h - C000_1FFFh
    UINT8 Range2[0x800];    // C001_0000h - C001_1FFFh
    UINT8 Reserved[0x800];
} SVM_MSR_PERMISSION_MAP;
C_ASSERT(sizeof(SVM_MSR_PERMISSION_MAP) == PAGE_SIZE * 2);

//
// The I/O permission map. Not used (IOIO interception is disabled) but has to
// point to a valid physical address range.
//
typedef struct _SVM_IO_PERMISSION_MAP
{
    UINT8 Bitmap[PAGE_SIZE * 3];
} SVM_IO_PERMISSION_MAP;

//
// The state of the emulated wait-for-SIPI state of a processor.
//
//  SVM_SIPI_STATE_RUNNING      The processor is not waiting for SIPI.
//  SVM_SIPI_STATE_WAITING      INIT was received and the processor is (or will
//                              soon be) waiting for SIPI.
//  SVM_SIPI_STATE_DELIVERED    SIPI was received. Bits 7:0 holds the vector.
//
#define SVM_SIPI_STATE_RUNNING      0u
#define SVM_SIPI_STATE_WAITING      1u
#define SVM_SIPI_STATE_DELIVERED    0x100u

//
// The per processor SVM state that needs to be visible to the other processors,
// for INIT-SIPI-SIPI emulation.
//
typedef struct _SVM_PROCESSOR_STATE
{
    //
    // The APIC ID of the processor (x2APIC ID, or the xAPIC ID when CPUID leaf
    // 0Bh is not available).
    //
    UINT32 ApicId;

    //
    // TRUE when the processor is running under MiniVisor.
    //
    volatile UINT32 Virtualized;

    //
    // One of SVM_SIPI_STATE_* values.
    //
    volatile UINT32 SipiState;

    UINT32 Reserved;
} SVM_PROCESSOR_STATE;

//
// The SVM context shared across all processors.
//
typedef struct _SVM_SHARED_CONTEXT
{
    //
    // The nested page tables used by all processors (identity mapping).
    //
    UINT64* NptPml4;
    UINT64 NptPml4Pa;

    //
    // The physical address of the xAPIC MMIO page, which is write-protected by
    // NPT to intercept writes to the interrupt command register (ICR).
    //
    UINT64 ApicBasePa;

    //
    // The PCIe ECAM (MMCONFIG) range, write-protected by NPT to trace config
    // space writes, and the page directory that maps it with 2MB pages.
    //
    UINT64 EcamBasePa;
    UINT64 EcamSize;
    UINT64* EcamPd;

    //
    // MMIO ranges write-protected by NPT (4KB pages) to trace device register
    // writes. See SvmHandleMmioWrite.
    //
    UINT64 MmioTraceBase[SVM_MMIO_TRACE_MAX];
    UINT64 MmioTraceSize[SVM_MMIO_TRACE_MAX];
    CONST CHAR* MmioTraceName[SVM_MMIO_TRACE_MAX];
    UINT32 MmioTraceCount;
    UINT32 Reserved4;

    //
    // Available SVM features.
    //
    BOOLEAN DecodeAssists;
    BOOLEAN FlushByAsid;
    BOOLEAN InitRedirection;
    BOOLEAN Reserved1[5];

    //
    // The original value of VM_CR to restore on uninstallation.
    //
    UINT64 OriginalVmCr;

    //
    // The number of entries in Processors.
    //
    UINT32 NumberOfProcessors;
    UINT32 Reserved2;

    //
    // The array of per processor states. Indexed by the processor number.
    //
    SVM_PROCESSOR_STATE* Processors;

    //
    // The staging buffer for microcode patches the guest loads, and the lock
    // serializing its use. See SvmLoadMicrocode in HostSvm.c.
    //
    UINT8* MicrocodeBuffer;
    volatile UINT32 MicrocodeLock;
    UINT32 Reserved3;
} SVM_SHARED_CONTEXT;

//
// The size of SVM_SHARED_CONTEXT.MicrocodeBuffer in pages.
//
#define SVM_MICROCODE_BUFFER_PAGES      16

//
// Set to 1 to intercept and log MSR writes and to intercept PAUSE (see
// SvmTraceMsr and SvmTraceHeartbeat). Changes the timing of the guest.
//
//
// Set to 1 for the stall watchdog: intercept NMI and PAUSE, and send NMI to
// processors that have not caused #VMEXIT for a while (see SvmWatchdog).
//
#ifndef SVM_WATCHDOG
#define SVM_WATCHDOG                    1
#endif

#ifndef SVM_TRACE_MSR_WRITES
#define SVM_TRACE_MSR_WRITES            0
#endif

//
// TRUE when MiniVisor uses AMD SVM, FALSE when Intel VT-x.
//
extern BOOLEAN g_MvSvmMode;

/*!
    @brief Builds the identity mapping nested page tables, with the xAPIC page
        write-protected.

    @param[in,out] SvmContext - The SVM shared context to initialize NptPml4 and
        NptPml4Pa.

    @return MV_STATUS_SUCCESS on success; otherwise, an appropriate error code.
 */
_Must_inspect_result_
MV_STATUS
InitializeNestedPageTables (
    _Inout_ SVM_SHARED_CONTEXT* SvmContext
    );

/*!
    @brief Returns the leaf NPT entry (1GB, 2MB or 4KB) mapping the address.

    @param[in] SvmContext - The SVM shared context.

    @param[in] PhysicalAddress - The guest physical address.

    @return The pointer to the entry, or NULL when not mapped.
 */
UINT64*
NptGetLeafEntry (
    _In_ SVM_SHARED_CONTEXT* SvmContext,
    _In_ UINT64 PhysicalAddress
    );

/*!
    @brief Frees the nested page tables.

    @param[in,out] SvmContext - The SVM shared context.
 */
VOID
CleanupNestedPageTables (
    _Inout_ SVM_SHARED_CONTEXT* SvmContext
    );

/*!
    @brief Converts the access rights returned by the LAR instruction to the
        VMCB segment attribute format.

    @param[in] SegmentSelector - The segment selector.

    @return The VMCB segment attribute.
 */
UINT16
GetSegmentAttributeForSvm (
    _In_ UINT16 SegmentSelector
    );
