/*!
    @file EfiLogger.c

    @brief EFI specific implementation of the logger.

    @details Logging becomes no-op at the runtime when UefiDebugLibConOut is used,
        ie, -D DEBUG_ON_SERIAL_PORT is not set. See use of mPostEBS in
        edk2/MdePkg/Library/UefiDebugLibConOut/DebugLib.c for this behavior.

    @author Satoshi Tanda

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#include "EfiLogger.h"
#include <Guid/EventGroup.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/PrintLib.h>
#include <Library/SynchronizationLib.h>
#include <Library/BaseLib.h>
#include <Library/SerialPortLib.h>
#include <Library/PcdLib.h>

//
// The event handle for ExitBootServices event subscription.
//
static EFI_EVENT g_EfiExitBootServicesEvent;

//
// FALSE during boot time. Once the system is transition to the run time, any
// EFI API that depends on boot services directly or indirectly cannot be called.
// The most significant implication is the console output cannot be used anymore.
//
static BOOLEAN g_AtRuntime;

//
// TRUE while the GDB stub owns the serial port.
//
static volatile BOOLEAN g_LoggerMuted;

//
// The firmware memory map as of ExitBootServices, for triple-fault diagnostics.
//
static UINT8 g_EfiMemoryMap[0x8000];
static UINTN g_EfiMemoryMapSize;
static UINTN g_EfiMemoryMapDescriptorSize;

/*!
    @brief Handles the ExitBootServices notification.

    @details The solo purpose of this handler is to report the end of console
        debug output.

    @param[in] Event - Unused.

    @param[in] Context - Unused.
 */
static
VOID
EFIAPI
ExitBootServicesHandler (
    EFI_EVENT Event,
    VOID* Context
    )
{
    {
        UINTN size = sizeof(g_EfiMemoryMap);
        UINTN key;
        UINT32 version;
        EFI_STATUS status;

        status = gBS->GetMemoryMap(&size,
                                   (EFI_MEMORY_DESCRIPTOR*)g_EfiMemoryMap,
                                   &key,
                                   &g_EfiMemoryMapDescriptorSize,
                                   &version);
        g_EfiMemoryMapSize = EFI_ERROR(status) ? 0 : size;
        LOG_INFO("Captured memory map: %r, %u bytes, descriptor %u",
                 status, (UINT32)size, (UINT32)g_EfiMemoryMapDescriptorSize);
    }
    LOG_INFO("ExitBootServices was called. Ending console logging if used.");
    gBS->CloseEvent(g_EfiExitBootServicesEvent);
    g_AtRuntime = TRUE;
}

/*!
    @brief Registers ExitBootServices notification.

    @return EFI_SUCCESS on success; otherwise, an appropriate error code.
 */
static
EFI_STATUS
RegisterNotification (
    )
{
    EFI_STATUS status;

    status = gBS->CreateEventEx(EVT_NOTIFY_SIGNAL,
                                TPL_NOTIFY,
                                ExitBootServicesHandler,
                                NULL,
                                &gEfiEventExitBootServicesGuid,
                                &g_EfiExitBootServicesEvent);
    if (EFI_ERROR(status))
    {
        LOG_ERROR("CreateEventEx failed : %r", status);
        goto Exit;
    }

Exit:
    return status;
}

EFI_STATUS
InitializeLogger (
    )
{
    EFI_STATUS status;

    status = RegisterNotification();
    if (EFI_ERROR(status))
    {
        LOG_ERROR("RegisterNotifications failed : %r", status);
        goto Exit;
    }

Exit:
    return status;
}

VOID
CleanupLogger (
    )
{
    if (g_AtRuntime == FALSE)
    {
        gBS->CloseEvent(g_EfiExitBootServicesEvent);
    }
}

VOID
MV_ASMAPI
LogMessage (
    LOG_LEVEL Level,
    CONST CHAR* FunctionName,
    CONST CHAR* Format,
    ...
    )
{
    //
    // Mapping from LOG_LEVEL to the EFI log level.
    //
    static CONST UINT64 debugLevelMapping[] =
    {
        0,
        DEBUG_ERROR,
        DEBUG_WARN,
        DEBUG_INFO,
        DEBUG_VERBOSE,
    };
    C_ASSERT(RTL_NUMBER_OF(debugLevelMapping) == LogLevelReserved);

    //
    // Serializes output from multiple processors, so that lines logged from
    // #VMEXIT handlers on different processors do not interleave.
    //
    static volatile UINT32 lock;

    VA_LIST args;
    CHAR8 message[400];

    if (g_LoggerMuted != FALSE)
    {
        return;
    }

    VA_START(args, Format);
    (VOID)AsciiVSPrint(message, sizeof(message), Format, args);
    VA_END(args);

    //
    // Give up waiting after about 1s (2.5G TSC cycles), so that a processor
    // stuck while holding the lock (eg, in a serial port access that never
    // completes) does not silence all others. Output may interleave then.
    //
    {
        UINT64 start = AsmReadTsc();
        BOOLEAN owned = TRUE;

        while (InterlockedCompareExchange32((UINT32*)&lock, 0, 1) != 0)
        {
            if ((AsmReadTsc() - start) > 2500000000ull)
            {
                owned = FALSE;
                break;
            }
            CpuPause();
        }
        DebugPrint(debugLevelMapping[Level], "%a: %a\n", FunctionName, message);
        if (owned != FALSE)
        {
            (VOID)InterlockedCompareExchange32((UINT32*)&lock, 1, 0);
        }
    }
}

VOID
MV_ASMAPI
LogEarlyErrorMessage (
    CONST CHAR* Format,
    ...
    )
{
    VA_LIST args;

    VA_START(args, Format);
    (VOID)DebugVPrint(DEBUG_ERROR, Format, args);
    VA_END(args);
}

VOID
LogFirmwareMemoryMap (
    UINT64 Start,
    UINT64 End
    )
{
    UINTN offset;

    if ((g_EfiMemoryMapSize == 0) || (g_EfiMemoryMapDescriptorSize == 0))
    {
        LOG_ERROR("MMAP: no memory map captured");
        return;
    }
    for (offset = 0; offset < g_EfiMemoryMapSize; offset += g_EfiMemoryMapDescriptorSize)
    {
        CONST EFI_MEMORY_DESCRIPTOR* d = (CONST EFI_MEMORY_DESCRIPTOR*)(g_EfiMemoryMap + offset);
        UINT64 end = d->PhysicalStart + EFI_PAGES_TO_SIZE((UINTN)d->NumberOfPages);

        if ((End != 0) && ((end <= Start) || (d->PhysicalStart >= End)))
        {
            continue;
        }
        LOG_ERROR("MMAP: %016llx-%016llx type %2u attr %llx",
                  d->PhysicalStart, end - 1, d->Type, d->Attribute);
    }
}

BOOLEAN
PlatformSerialPoll (
    VOID
    )
{
    return SerialPortPoll();
}

UINT8
PlatformSerialReadByte (
    VOID
    )
{
    UINT8 c = 0;

    while (SerialPortRead(&c, 1) != 1)
    {
        CpuPause();
    }
    return c;
}

VOID
PlatformSerialWrite (
    CONST VOID* Data,
    UINT64 Length
    )
{
    (VOID)SerialPortWrite((UINT8*)Data, (UINTN)Length);
}

VOID
SetLoggerMuted (
    BOOLEAN Muted
    )
{
    g_LoggerMuted = Muted;
}

//
// Birman+ console UART: FCH UART0, MMIO, register stride 4 (DesignWare APB UART).
//
#define EFI_DEBUG_UART_BASE     0xFEDC9000ull

VOID
PlatformSerialRegisters (
    UINT32* Registers
    )
{
    //
    // IER(1) IIR(2) LCR(3) MCR(4) LSR(5) MSR(6), DesignWare USR(0x7c) TFL(0x80)
    // RFL(0x84). Reading IIR/LSR/MSR clears latched interrupt/status bits, but
    // not received data.
    //
    static CONST UINT32 offsets[] = { 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x7c, 0x80, 0x84 };

    UINT32 control = 0;

    for (UINT32 i = 0; i < 9; ++i)
    {
        Registers[i] = *(volatile UINT32*)(UINTN)(EFI_DEBUG_UART_BASE + offsets[i]);
    }

    //
    // The SerialPortLib view: its register base, stride, MMIO flag and
    // control bits (EFI_SERIAL_INPUT_BUFFER_EMPTY 0x200 is LSR.RXRDY == 0).
    //
    (VOID)SerialPortGetControl(&control);
    Registers[9] = (UINT32)PcdGet64(PcdSerialRegisterBase);
    Registers[10] = PcdGet32(PcdSerialRegisterStride) | (PcdGetBool(PcdSerialUseMmio) ? 0x100 : 0);
    Registers[11] = control;
}
