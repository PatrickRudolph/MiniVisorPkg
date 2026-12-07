/*!
    @file GdbStub.c

    @brief Minimal GDB remote serial protocol stub over the debug serial port.

    @details Runs in the #VMEXIT handler of a stopped processor (GIF=0) and polls
        the serial port. All log output is muted while the stub runs, but other
        agents (eg, the SMM handler) may still write to the same port: packets
        are acknowledged and retransmitted on checksum errors, and GDB ignores
        bytes outside packets.

        Supported packets: ?, g, G, p, P, m, M, c, s (report the stop again),
        D (detach), k (reset the platform through CF9), qSupported,
        qXfer:features:read:target.xml, qAttached, qC, qfThreadInfo,
        qsThreadInfo, qRcmd (monitor commands, see "monitor help").

        Register order (amd64 core): rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rip
        (8 bytes each), eflags cs ss ds es fs gs (4 bytes each). x87/SSE
        registers are not provided and show as unavailable.
 */
#include "GdbStub.h"
#include "Svm.h"
#include "Logger.h"
#include "MemoryAccess.h"
#include "Platform.h"
#include <Library/PrintLib.h>

#define GDB_PACKET_SIZE     0x1000
#define GDB_MAX_MEM         0x7f0       // bytes per m/M packet, hex fits GDB_PACKET_SIZE
#define GDB_REG_COUNT       24
#define GDB_ACK_TSC_TIMEOUT 5000000000ull   // ~2s at 2.5GHz

#if defined(_MSC_VER)
#define GDB_READ_TSC()      __rdtsc()
#else
#define GDB_READ_TSC()      __builtin_ia32_rdtsc()
#endif

/*!
    @brief Resets the platform through the CF9 reset control register.
 */
static
VOID
GdbResetPlatform (
    VOID
    )
{
#if defined(_MSC_VER)
    __outbyte(0xcf9, 0x02);
    __outbyte(0xcf9, 0x0e);
#else
    __asm__ __volatile__("outb %0, %1" : : "a"((UINT8)0x02), "Nd"((UINT16)0xcf9));
    __asm__ __volatile__("outb %0, %1" : : "a"((UINT8)0x0e), "Nd"((UINT16)0xcf9));
#endif
    MV_PANIC();
}

#define GDB_STATUS_TSC_PERIOD  7500000000ull  // ~3s at 2.5GHz

static UINT32 g_GdbRxCount;
static UINT8 g_GdbRxLast;

static CHAR g_GdbIn[GDB_PACKET_SIZE + 1];
static CHAR g_GdbOut[GDB_PACKET_SIZE + 1];
static UINT8 g_GdbMem[GDB_MAX_MEM];
static BOOLEAN g_GdbPhysical;

static CONST CHAR g_GdbHexDigits[] = "0123456789abcdef";

static CONST CHAR g_GdbTargetXml[] =
    "<?xml version=\"1.0\"?>"
    "<!DOCTYPE target SYSTEM \"gdb-target.dtd\">"
    "<target version=\"1.0\"><architecture>i386:x86-64</architecture></target>";

//
// Helpers
//
static
INT32
GdbHexValue (
    _In_ CHAR C
    )
{
    if ((C >= '0') && (C <= '9'))
    {
        return C - '0';
    }
    if ((C >= 'a') && (C <= 'f'))
    {
        return C - 'a' + 10;
    }
    if ((C >= 'A') && (C <= 'F'))
    {
        return C - 'A' + 10;
    }
    return -1;
}

/*!
    @brief Parses a big-endian hex number, advancing *Text past it.
 */
static
UINT64
GdbParseHex (
    _Inout_ CONST CHAR** Text
    )
{
    UINT64 value = 0;
    INT32 digit;

    while ((digit = GdbHexValue(**Text)) >= 0)
    {
        value = (value << 4) | (UINT64)digit;
        (*Text)++;
    }
    return value;
}

/*!
    @brief Appends Size bytes as hex (memory order) to Out at *Pos.
 */
static
VOID
GdbPutHexBytes (
    _Inout_ CHAR* Out,
    _Inout_ UINT32* Pos,
    _In_reads_bytes_(Size) CONST VOID* Data,
    _In_ UINT32 Size
    )
{
    CONST UINT8* bytes = (CONST UINT8*)Data;

    for (UINT32 i = 0; (i < Size) && (*Pos + 2 < GDB_PACKET_SIZE); ++i)
    {
        Out[(*Pos)++] = g_GdbHexDigits[bytes[i] >> 4];
        Out[(*Pos)++] = g_GdbHexDigits[bytes[i] & 0xf];
    }
    Out[*Pos] = '\0';
}

/*!
    @brief Decodes hex into bytes. Returns the number of bytes decoded.
 */
static
UINT32
GdbGetHexBytes (
    _In_ CONST CHAR* Text,
    _Out_writes_bytes_(MaxSize) VOID* Data,
    _In_ UINT32 MaxSize
    )
{
    UINT8* bytes = (UINT8*)Data;
    UINT32 i;

    for (i = 0; i < MaxSize; ++i)
    {
        INT32 hi = GdbHexValue(Text[i * 2]);
        INT32 lo = (hi >= 0) ? GdbHexValue(Text[i * 2 + 1]) : -1;

        if (lo < 0)
        {
            break;
        }
        bytes[i] = (UINT8)((hi << 4) | lo);
    }
    return i;
}

static
VOID
GdbCopyString (
    _Out_ CHAR* Out,
    _In_ CONST CHAR* In
    )
{
    UINT32 i;

    for (i = 0; (In[i] != '\0') && (i < GDB_PACKET_SIZE); ++i)
    {
        Out[i] = In[i];
    }
    Out[i] = '\0';
}

static
BOOLEAN
GdbStartsWith (
    _In_ CONST CHAR* Text,
    _In_ CONST CHAR* Prefix
    )
{
    while (*Prefix != '\0')
    {
        if (*Text++ != *Prefix++)
        {
            return FALSE;
        }
    }
    return TRUE;
}

//
// Packet I/O
//
static
VOID
GdbPutChar (
    _In_ CHAR C
    )
{
    PlatformSerialWrite(&C, 1);
}

/*!
    @brief Reads one byte from the serial port. While waiting, prints a status
        line (outside of packets) every ~3s with the UART registers and the
        receive counters, to diagnose a receive path that delivers nothing.
 */
static
CHAR
GdbReadByte (
    VOID
    )
{
    UINT64 last = GDB_READ_TSC();

    while (PlatformSerialPoll() == FALSE)
    {
        if ((GDB_READ_TSC() - last) > GDB_STATUS_TSC_PERIOD)
        {
            static CHAR line[200];
            UINT32 r[12];

            PlatformSerialRegisters(r);
            (VOID)AsciiSPrint(line, sizeof(line),
                              "\r\n[gdbstub] rx %u last %02x ier %x iir %x lcr %x mcr %x "
                              "lsr %x msr %x usr %x tfl %x rfl %x | lib base %x stride %x ctl %x\r\n",
                              g_GdbRxCount, g_GdbRxLast, r[0], r[1], r[2], r[3], r[4],
                              r[5], r[6], r[7], r[8], r[9], r[10], r[11]);
            PlatformSerialWrite(line, AsciiStrLen(line));
            last = GDB_READ_TSC();
        }
    }
    g_GdbRxLast = PlatformSerialReadByte();
    g_GdbRxCount++;
    return (CHAR)g_GdbRxLast;
}

/*!
    @brief Receives one packet into g_GdbIn. Ctrl-C outside a packet is
        returned as the packet "?".
 */
static
VOID
GdbReceivePacket (
    VOID
    )
{
    for (;;)
    {
        UINT32 length = 0;
        UINT8 checksum = 0;
        CHAR c;
        INT32 hi, lo;

        do
        {
            c = GdbReadByte();
            if (c == 0x03)
            {
                GdbCopyString(g_GdbIn, "?");
                return;
            }
        } while (c != '$');

        for (;;)
        {
            c = GdbReadByte();
            if ((c == '#') || (c == '$') || (length >= GDB_PACKET_SIZE))
            {
                break;
            }
            checksum += (UINT8)c;
            g_GdbIn[length++] = c;
        }
        g_GdbIn[length] = '\0';
        if (c != '#')
        {
            GdbPutChar('-');
            continue;
        }

        hi = GdbHexValue(GdbReadByte());
        lo = GdbHexValue(GdbReadByte());
        if ((hi < 0) || (lo < 0) || ((UINT8)((hi << 4) | lo) != checksum))
        {
            GdbPutChar('-');
            continue;
        }
        GdbPutChar('+');
        return;
    }
}

/*!
    @brief Sends a packet and waits for '+'. Retransmits on '-', gives up
        waiting after about 2s (eg, ack mode confused by line noise).
 */
static
VOID
GdbSendPacket (
    _In_ CONST CHAR* Data
    )
{
    for (UINT32 attempt = 0; attempt < 8; ++attempt)
    {
        UINT8 checksum = 0;
        UINT32 length = 0;
        CHAR trailer[3];
        UINT64 start;

        while (Data[length] != '\0')
        {
            checksum += (UINT8)Data[length++];
        }
        GdbPutChar('$');
        PlatformSerialWrite(Data, length);
        trailer[0] = '#';
        trailer[1] = g_GdbHexDigits[checksum >> 4];
        trailer[2] = g_GdbHexDigits[checksum & 0xf];
        PlatformSerialWrite(trailer, sizeof(trailer));

        start = GDB_READ_TSC();
        while ((GDB_READ_TSC() - start) < GDB_ACK_TSC_TIMEOUT)
        {
            CHAR c;

            if (PlatformSerialPoll() == FALSE)
            {
                continue;
            }
            c = GdbReadByte();
            if (c == '+')
            {
                return;
            }
            if (c == '-')
            {
                break;
            }
        }
        if ((GDB_READ_TSC() - start) >= GDB_ACK_TSC_TIMEOUT)
        {
            return;
        }
    }
}

/*!
    @brief Sends text as console output ("O" packet).
 */
static
VOID
GdbConsoleOutput (
    _In_ CONST CHAR* Text
    )
{
    UINT32 pos = 1;
    UINT32 length = 0;

    while (Text[length] != '\0')
    {
        length++;
    }
    g_GdbOut[0] = 'O';
    GdbPutHexBytes(g_GdbOut, &pos, Text, length);
    GdbSendPacket(g_GdbOut);
}

//
// Registers
//
static
UINT64*
GdbRegister64 (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT32 Index
    )
{
    GUEST_REGISTERS* r = GuestContext->StackBasedRegisters;
    VMCB_STATE_SAVE_AREA* s = &GuestContext->Vmcb->StateSaveArea;

    switch (Index)
    {
    case 0: return &s->Rax;
    case 1: return &r->Rbx;
    case 2: return &r->Rcx;
    case 3: return &r->Rdx;
    case 4: return &r->Rsi;
    case 5: return &r->Rdi;
    case 6: return &r->Rbp;
    case 7: return &s->Rsp;
    case 8: return &r->R8;
    case 9: return &r->R9;
    case 10: return &r->R10;
    case 11: return &r->R11;
    case 12: return &r->R12;
    case 13: return &r->R13;
    case 14: return &r->R14;
    case 15: return &r->R15;
    case 16: return &s->Rip;
    default: return NULL;
    }
}

static
UINT32
GdbRegisterSize (
    _In_ UINT32 Index
    )
{
    return (Index <= 16) ? 8 : 4;
}

static
UINT64
GdbReadRegister (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT32 Index
    )
{
    VMCB_STATE_SAVE_AREA* s = &GuestContext->Vmcb->StateSaveArea;

    if (Index <= 16)
    {
        return *GdbRegister64(GuestContext, Index);
    }
    switch (Index)
    {
    case 17: return (UINT32)s->Rflags;
    case 18: return s->Cs.Selector;
    case 19: return s->Ss.Selector;
    case 20: return s->Ds.Selector;
    case 21: return s->Es.Selector;
    case 22: return s->Fs.Selector;
    case 23: return s->Gs.Selector;
    default: return 0;
    }
}

static
VOID
GdbWriteRegister (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT32 Index,
    _In_ UINT64 Value
    )
{
    VMCB_STATE_SAVE_AREA* s = &GuestContext->Vmcb->StateSaveArea;

    if (Index <= 16)
    {
        *GdbRegister64(GuestContext, Index) = Value;
        if (Index == 0)
        {
            GuestContext->StackBasedRegisters->Rax = Value;
        }
        return;
    }
    if (Index == 17)
    {
        s->Rflags = (UINT32)Value;
    }
    //
    // Segment selectors are read-only: the hidden parts would not match.
    //
}

static
VOID
GdbReadAllRegisters (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    UINT32 pos = 0;

    for (UINT32 i = 0; i < GDB_REG_COUNT; ++i)
    {
        UINT64 value = GdbReadRegister(GuestContext, i);

        GdbPutHexBytes(g_GdbOut, &pos, &value, GdbRegisterSize(i));
    }
    GdbSendPacket(g_GdbOut);
}

static
VOID
GdbWriteAllRegisters (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* Text
    )
{
    for (UINT32 i = 0; i < GDB_REG_COUNT; ++i)
    {
        UINT64 value = 0;
        UINT32 size = GdbRegisterSize(i);

        if (GdbGetHexBytes(Text, &value, size) != size)
        {
            break;
        }
        GdbWriteRegister(GuestContext, i, value);
        Text += size * 2;
    }
    GdbSendPacket("OK");
}

//
// Memory
//

/*!
    @brief Reads or writes guest physical memory page by page. Returns the
        number of bytes transferred.
 */
static
UINT32
GdbAccessPhysical (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 Address,
    _Inout_ UINT8* Buffer,
    _In_ UINT32 Size,
    _In_ BOOLEAN Write
    )
{
    MEMORY_ACCESS_CONTEXT* mac = GuestContext->Contexts->MemoryAccessContext;
    UINT32 done = 0;

    while (done < Size)
    {
        UINT64 pa = Address + done;
        UINT32 chunk = (UINT32)MV_MIN((UINT64)(Size - done), PAGE_SIZE - (pa & (PAGE_SIZE - 1)));

        AccessGuestPhysicalPage(mac, Write, pa, Buffer + done, chunk);
        done += chunk;
    }
    return done;
}

/*!
    @brief Reads or writes guest virtual memory (current guest CR3) page by
        page. Returns the number of bytes transferred.
 */
static
UINT32
GdbAccessVirtual (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 Address,
    _Inout_ UINT8* Buffer,
    _In_ UINT32 Size,
    _In_ BOOLEAN Write
    )
{
    MEMORY_ACCESS_CONTEXT* mac = GuestContext->Contexts->MemoryAccessContext;
    UINT32 done = 0;

    while (done < Size)
    {
        MEMORY_ACCESS_ERROR_INFORMATION errorInfo;
        UINT64 va = Address + done;
        UINT32 chunk = (UINT32)MV_MIN(Size - done, PAGE_SIZE - (va & (PAGE_SIZE - 1)));
        BOOLEAN ok;

        if (Write)
        {
            ok = WriteGuestVirtualAddress(mac, TRUE, va, Buffer + done, chunk, &errorInfo);
        }
        else
        {
            ok = ReadGuestVirtualAddress(mac, TRUE, va, Buffer + done, chunk, &errorInfo);
        }
        if (ok == FALSE)
        {
            break;
        }
        done += chunk;
    }
    return done;
}

static
UINT32
GdbAccessMemory (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT64 Address,
    _Inout_ UINT8* Buffer,
    _In_ UINT32 Size,
    _In_ BOOLEAN Write
    )
{
    return g_GdbPhysical ?
        GdbAccessPhysical(GuestContext, Address, Buffer, Size, Write) :
        GdbAccessVirtual(GuestContext, Address, Buffer, Size, Write);
}

static
VOID
GdbReadMemory (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* Args
    )
{
    UINT64 address = GdbParseHex(&Args);
    UINT32 size, done, pos = 0;

    if (*Args++ != ',')
    {
        GdbSendPacket("E01");
        return;
    }
    //
    // Not MV_MIN(GdbParseHex(...)): the macro would parse twice.
    //
    size = (UINT32)GdbParseHex(&Args);
    size = MV_MIN(size, GDB_MAX_MEM);
    done = GdbAccessMemory(GuestContext, address, g_GdbMem, size, FALSE);
    if ((done == 0) && (size != 0))
    {
        GdbSendPacket("E14");
        return;
    }
    GdbPutHexBytes(g_GdbOut, &pos, g_GdbMem, done);
    GdbSendPacket(g_GdbOut);
}

static
VOID
GdbWriteMemory (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* Args
    )
{
    UINT64 address = GdbParseHex(&Args);
    UINT32 size;

    if (*Args++ != ',')
    {
        GdbSendPacket("E01");
        return;
    }
    size = (UINT32)GdbParseHex(&Args);
    if ((*Args++ != ':') || (size > GDB_MAX_MEM) ||
        (GdbGetHexBytes(Args, g_GdbMem, size) != size))
    {
        GdbSendPacket("E01");
        return;
    }
    if (GdbAccessMemory(GuestContext, address, g_GdbMem, size, TRUE) != size)
    {
        GdbSendPacket("E14");
        return;
    }
    GdbSendPacket("OK");
}

//
// Monitor commands
//
//
// MV_ASMAPI (EFIAPI): with GCC, EDK2's VA_LIST is the MS ABI va_list and only
// works in functions using the MS calling convention.
//
static
VOID
MV_ASMAPI
GdbMonitorPrintf (
    _In_ CONST CHAR* Format,
    ...
    )
{
    static CHAR text[400];
    VA_LIST args;

    VA_START(args, Format);
    (VOID)AsciiVSPrint(text, sizeof(text), Format, args);
    VA_END(args);
    GdbConsoleOutput(text);
}

static
VOID
GdbMonitorRegs (
    _Inout_ GUEST_CONTEXT* GuestContext
    )
{
    CONST VMCB* vmcb = GuestContext->Vmcb;
    CONST VMCB_STATE_SAVE_AREA* s = &vmcb->StateSaveArea;
    static CONST CHAR* names[] = { "es", "cs", "ss", "ds", "fs", "gs", "gdtr", "ldtr", "idtr", "tr" };
    CONST VMCB_SEGMENT* segs[] = { &s->Es, &s->Cs, &s->Ss, &s->Ds, &s->Fs, &s->Gs,
                                   &s->Gdtr, &s->Ldtr, &s->Idtr, &s->Tr };

    GdbMonitorPrintf("cpu %u exit %llx info1 %llx info2 %llx intinfo %llx\n",
                     GuestContext->Contexts->ProcessorNumber,
                     vmcb->ControlArea.ExitCode, vmcb->ControlArea.ExitInfo1,
                     vmcb->ControlArea.ExitInfo2, vmcb->ControlArea.ExitIntInfo);
    GdbMonitorPrintf("cr0 %llx cr2 %llx cr3 %llx cr4 %llx efer %llx cpl %u\n",
                     s->Cr0, s->Cr2, s->Cr3, s->Cr4, s->Efer, s->Cpl);
    GdbMonitorPrintf("dr6 %llx dr7 %llx gpat %llx kgsbase %llx lstar %llx\n",
                     s->Dr6, s->Dr7, s->GPat, s->KernelGsBase, s->LStar);
    for (UINT32 i = 0; i < RTL_NUMBER_OF(names); ++i)
    {
        GdbMonitorPrintf("%-4a sel %04x attr %04x limit %08x base %016llx\n",
                         names[i], segs[i]->Selector, segs[i]->Attrib,
                         segs[i]->Limit, segs[i]->Base);
    }
}

static
VOID
GdbMonitorTranslate (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* Args
    )
{
    MEMORY_ACCESS_CONTEXT* mac = GuestContext->Contexts->MemoryAccessContext;
    UINT64 va, pa;

    while (*Args == ' ')
    {
        Args++;
    }
    if ((Args[0] == '0') && ((Args[1] == 'x') || (Args[1] == 'X')))
    {
        Args += 2;
    }
    va = GdbParseHex(&Args);
    pa = GetPhysicalAddressForGuest(mac, va, NULL);
    if (pa == MV_INVALID_PHYSICAL_ADDRESS)
    {
        GdbMonitorPrintf("%llx: not mapped (cr3 %llx)\n", va, GuestContext->Vmcb->StateSaveArea.Cr3);
    }
    else
    {
        GdbMonitorPrintf("%llx -> pa %llx\n", va, pa);
    }
}

static
VOID
GdbMonitor (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ CONST CHAR* HexCommand
    )
{
    static CHAR command[128];
    UINT32 length;

    length = GdbGetHexBytes(HexCommand, command, sizeof(command) - 1);
    command[length] = '\0';

    if (GdbStartsWith(command, "regs"))
    {
        GdbMonitorRegs(GuestContext);
    }
    else if (GdbStartsWith(command, "phys"))
    {
        g_GdbPhysical = TRUE;
        GdbMonitorPrintf("memory accesses use guest physical addresses\n");
    }
    else if (GdbStartsWith(command, "virt"))
    {
        g_GdbPhysical = FALSE;
        GdbMonitorPrintf("memory accesses use guest virtual addresses (cr3 %llx)\n",
                         GuestContext->Vmcb->StateSaveArea.Cr3);
    }
    else if (GdbStartsWith(command, "v2p"))
    {
        GdbMonitorTranslate(GuestContext, command + 3);
    }
    else if (GdbStartsWith(command, "reset"))
    {
        GdbMonitorPrintf("resetting through CF9\n");
        GdbSendPacket("OK");
        GdbResetPlatform();
    }
    else
    {
        GdbMonitorPrintf("MiniVisor GDB stub monitor commands:\n"
                         "  regs       control/segment registers and exit info\n"
                         "  phys       m/M packets use guest physical addresses\n"
                         "  virt       m/M packets use guest virtual addresses (default)\n"
                         "  v2p <va>   translate a guest virtual address\n"
                         "  reset      reset the platform (CF9)\n");
    }
    GdbSendPacket("OK");
}

//
// qXfer:features:read:target.xml:offset,length
//
static
VOID
GdbTargetXml (
    _In_ CONST CHAR* Args
    )
{
    UINT64 offset, length;
    UINT32 total = sizeof(g_GdbTargetXml) - 1;
    UINT32 pos = 1;

    offset = GdbParseHex(&Args);
    if (*Args++ != ',')
    {
        GdbSendPacket("E01");
        return;
    }
    length = GdbParseHex(&Args);
    if (offset >= total)
    {
        GdbSendPacket("l");
        return;
    }
    length = MV_MIN(length, MV_MIN(total - offset, GDB_PACKET_SIZE - 2));
    g_GdbOut[0] = ((offset + length) >= total) ? 'l' : 'm';
    for (UINT64 i = 0; i < length; ++i)
    {
        g_GdbOut[pos++] = g_GdbTargetXml[offset + i];
    }
    g_GdbOut[pos] = '\0';
    GdbSendPacket(g_GdbOut);
}

VOID
GdbStubRun (
    GUEST_CONTEXT* GuestContext,
    UINT32 Signal,
    BOOLEAN Resumable
    )
{
    static CHAR stopReply[4];

    stopReply[0] = 'S';
    stopReply[1] = g_GdbHexDigits[(Signal >> 4) & 0xf];
    stopReply[2] = g_GdbHexDigits[Signal & 0xf];
    stopReply[3] = '\0';

    LOG_ERROR("GDB stub active on processor %u. Logging muted. Connect with: "
              "target remote | dutctl -s <host> serial",
              GuestContext->Contexts->ProcessorNumber);
    SetLoggerMuted(TRUE);

    //
    // Announce the stop, in case GDB is already connected.
    //
    GdbSendPacket(stopReply);

    for (;;)
    {
        CONST CHAR* args;
        UINT32 pos;

        GdbReceivePacket();
        args = g_GdbIn + 1;

        switch (g_GdbIn[0])
        {
        case 'c':
            if (Resumable)
            {
                //
                // GDB now waits for a stop that never comes: interrupt and
                // disconnect it after the guest resumed.
                //
                SetLoggerMuted(FALSE);
                LOG_ERROR("GDB: guest resumed on processor %u",
                          GuestContext->Contexts->ProcessorNumber);
                return;
            }
            GdbSendPacket(stopReply);
            break;

        case '?':
        case 's':
            //
            // The processor cannot resume after a shutdown: report the stop.
            //
            GdbSendPacket(stopReply);
            break;

        case 'g':
            GdbReadAllRegisters(GuestContext);
            break;

        case 'G':
            GdbWriteAllRegisters(GuestContext, args);
            break;

        case 'p':
        {
            UINT32 index = (UINT32)GdbParseHex(&args);
            UINT64 value;

            if (index >= GDB_REG_COUNT)
            {
                GdbSendPacket("E45");
                break;
            }
            value = GdbReadRegister(GuestContext, index);
            pos = 0;
            GdbPutHexBytes(g_GdbOut, &pos, &value, GdbRegisterSize(index));
            GdbSendPacket(g_GdbOut);
            break;
        }

        case 'P':
        {
            UINT32 index = (UINT32)GdbParseHex(&args);
            UINT64 value = 0;

            if ((*args++ != '=') || (index >= GDB_REG_COUNT))
            {
                GdbSendPacket("E01");
                break;
            }
            (VOID)GdbGetHexBytes(args, &value, GdbRegisterSize(index));
            GdbWriteRegister(GuestContext, index, value);
            GdbSendPacket("OK");
            break;
        }

        case 'm':
            GdbReadMemory(GuestContext, args);
            break;

        case 'M':
            GdbWriteMemory(GuestContext, args);
            break;

        case 'H':
        case 'T':
            GdbSendPacket("OK");
            break;

        case 'D':
            GdbSendPacket("OK");
            if (Resumable)
            {
                SetLoggerMuted(FALSE);
                LOG_ERROR("GDB detached from processor %u, guest resumed",
                          GuestContext->Contexts->ProcessorNumber);
                return;
            }
            //
            // The processor cannot resume: stay in the stub for a reconnect.
            //
            break;

        case 'k':
            GdbResetPlatform();
            break;

        case 'q':
            if (GdbStartsWith(g_GdbIn, "qSupported"))
            {
                GdbSendPacket("PacketSize=1000;qXfer:features:read+");
            }
            else if (GdbStartsWith(g_GdbIn, "qXfer:features:read:target.xml:"))
            {
                GdbTargetXml(g_GdbIn + sizeof("qXfer:features:read:target.xml:") - 1);
            }
            else if (GdbStartsWith(g_GdbIn, "qAttached"))
            {
                GdbSendPacket("1");
            }
            else if (GdbStartsWith(g_GdbIn, "qC"))
            {
                GdbSendPacket("QC1");
            }
            else if (GdbStartsWith(g_GdbIn, "qfThreadInfo"))
            {
                GdbSendPacket("m1");
            }
            else if (GdbStartsWith(g_GdbIn, "qsThreadInfo"))
            {
                GdbSendPacket("l");
            }
            else if (GdbStartsWith(g_GdbIn, "qRcmd,"))
            {
                GdbMonitor(GuestContext, g_GdbIn + sizeof("qRcmd,") - 1);
            }
            else
            {
                GdbSendPacket("");
            }
            break;

        default:
            GdbSendPacket("");
            break;
        }
    }
}
