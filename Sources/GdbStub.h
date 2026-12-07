/*!
    @file GdbStub.h

    @brief Minimal GDB remote serial protocol stub over the debug serial port.

    @details Entered on the processor that triple-faulted. Supports reading and
        writing registers and memory (guest virtual or physical), plus monitor
        commands. Connect with:
            (gdb) target remote | dutctl -s <host> serial
 */
#pragma once
#include "Common.h"
#include "HostUtils.h"

/*!
    @brief Runs the GDB stub on the current processor until GDB detaches.

    @param[in,out] GuestContext - The guest context of the stopped processor.

    @param[in] Signal - The signal reported to GDB (eg, 11 for SIGSEGV).

    @param[in] Resumable - TRUE if "continue" may resume the guest (the stub
        returns); FALSE after a triple fault (continue reports the stop again).
 */
VOID
GdbStubRun (
    _Inout_ GUEST_CONTEXT* GuestContext,
    _In_ UINT32 Signal,
    _In_ BOOLEAN Resumable
    );
