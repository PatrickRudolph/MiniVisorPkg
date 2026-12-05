/*!
    @file EfiIntrinsicsGcc.c

    @brief Implementation of MSVC intrinsics for GCC and Clang.

    @details MiniVisor is written with MSVC intrinsics. EDK2 tool chains other
        than MSVC do not provide them, so this file implements the subset used
        by the project with inline assembly. The prototypes are in EfiCommon.h.

    @copyright Copyright (c) 2020 - , Satoshi Tanda. All rights reserved.
 */
#include "EfiCommon.h"

#if !defined(_MSC_VER)

//
// Converts RFLAGS after a VMX instruction into the VMX_RESULT value.
//  0 = success, 1 = VMfailValid (ZF=1), 2 = VMfailInvalid (CF=1)
//
#define VMX_RESULT_FROM_FLAGS(Zf, Cf)   ((Zf) ? 1 : ((Cf) ? 2 : 0))

unsigned __int64 __readcr0(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("mov %%cr0, %0" : "=r"(value));
    return value;
}

unsigned __int64 __readcr2(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("mov %%cr2, %0" : "=r"(value));
    return value;
}

unsigned __int64 __readcr3(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(value));
    return value;
}

unsigned __int64 __readcr4(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(value));
    return value;
}

unsigned __int64 __readcr8(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("mov %%cr8, %0" : "=r"(value));
    return value;
}

unsigned __int64 __readdr(unsigned int Register)
{
    unsigned __int64 value;

    switch (Register)
    {
    case 0: __asm__ __volatile__("mov %%dr0, %0" : "=r"(value)); break;
    case 1: __asm__ __volatile__("mov %%dr1, %0" : "=r"(value)); break;
    case 2: __asm__ __volatile__("mov %%dr2, %0" : "=r"(value)); break;
    case 3: __asm__ __volatile__("mov %%dr3, %0" : "=r"(value)); break;
    case 6: __asm__ __volatile__("mov %%dr6, %0" : "=r"(value)); break;
    case 7: __asm__ __volatile__("mov %%dr7, %0" : "=r"(value)); break;
    default: value = 0; break;
    }
    return value;
}

unsigned __int64 __readeflags(void)
{
    unsigned __int64 value;
    __asm__ __volatile__("pushfq; popq %0" : "=r"(value) :: "memory");
    return value;
}

unsigned __int64 __readmsr(unsigned long Register)
{
    unsigned int low, high;
    __asm__ __volatile__("rdmsr" : "=a"(low), "=d"(high) : "c"((unsigned int)Register));
    return ((unsigned __int64)high << 32) | low;
}

void __writemsr(unsigned long Register, unsigned __int64 Value)
{
    __asm__ __volatile__("wrmsr"
                         :
                         : "c"((unsigned int)Register),
                           "a"((unsigned int)Value),
                           "d"((unsigned int)(Value >> 32))
                         : "memory");
}

unsigned char __vmx_on(unsigned __int64* VmsSupportPhysicalAddress)
{
    unsigned char zf, cf;
    __asm__ __volatile__("vmxon %2; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         : "m"(*VmsSupportPhysicalAddress)
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

unsigned char __vmx_vmclear(unsigned __int64* VmcsPhysicalAddress)
{
    unsigned char zf, cf;
    __asm__ __volatile__("vmclear %2; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         : "m"(*VmcsPhysicalAddress)
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

unsigned char __vmx_vmptrld(unsigned __int64* VmcsPhysicalAddress)
{
    unsigned char zf, cf;
    __asm__ __volatile__("vmptrld %2; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         : "m"(*VmcsPhysicalAddress)
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

void __vmx_vmptrst(unsigned __int64* VmcsPhysicalAddress)
{
    __asm__ __volatile__("vmptrst %0" : "=m"(*VmcsPhysicalAddress) :: "cc", "memory");
}

unsigned char __vmx_vmlaunch(void)
{
    unsigned char zf, cf;

    //
    // On success, this does not return and the processor continues at the
    // guest RIP configured in the VMCS (see EnableHypervisor). General purpose
    // registers keep their current values, which the caller relies on.
    //
    __asm__ __volatile__("vmlaunch; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         :
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

unsigned char __vmx_vmresume(void)
{
    unsigned char zf, cf;
    __asm__ __volatile__("vmresume; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         :
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

unsigned char __vmx_vmread(unsigned __int64 Field, unsigned __int64* FieldValue)
{
    unsigned char zf, cf;
    unsigned __int64 value;
    __asm__ __volatile__("vmread %3, %2; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf), "=r"(value)
                         : "r"(Field)
                         : "cc");
    *FieldValue = value;
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

unsigned char __vmx_vmwrite(unsigned __int64 Field, unsigned __int64 FieldValue)
{
    unsigned char zf, cf;
    __asm__ __volatile__("vmwrite %3, %2; setz %0; setc %1"
                         : "=qm"(zf), "=qm"(cf)
                         : "r"(Field), "rm"(FieldValue)
                         : "cc", "memory");
    return VMX_RESULT_FROM_FLAGS(zf, cf);
}

void __vmx_off(void)
{
    __asm__ __volatile__("vmxoff" ::: "cc", "memory");
}

void __svm_vmload(unsigned __int64 VmcbPhysicalAddress)
{
    __asm__ __volatile__("vmload %%rax" :: "a"(VmcbPhysicalAddress) : "memory");
}

void __svm_vmsave(unsigned __int64 VmcbPhysicalAddress)
{
    __asm__ __volatile__("vmsave %%rax" :: "a"(VmcbPhysicalAddress) : "memory");
}

void __svm_stgi(void)
{
    __asm__ __volatile__("stgi" ::: "memory");
}

void __svm_clgi(void)
{
    __asm__ __volatile__("clgi" ::: "memory");
}

unsigned long __segmentlimit(unsigned long Selector)
{
    unsigned long limit;

    //
    // LSL leaves the destination unchanged when the selector is invalid. MSVC
    // returns 0 in that case too, practically.
    //
    limit = 0;
    __asm__ __volatile__("lsl %1, %0" : "+r"(limit) : "r"(Selector) : "cc");
    return limit;
}

void __cpuid(int CpuInfo[4], int FunctionId)
{
    __cpuidex(CpuInfo, FunctionId, 0);
}

void __cpuidex(int CpuInfo[4], int FunctionId, int SubFunctionId)
{
    __asm__ __volatile__("cpuid"
                         : "=a"(CpuInfo[0]), "=b"(CpuInfo[1]), "=c"(CpuInfo[2]), "=d"(CpuInfo[3])
                         : "a"(FunctionId), "c"(SubFunctionId));
}

void __debugbreak(void)
{
    __asm__ __volatile__("int3");
}

void __invlpg(void* Address)
{
    __asm__ __volatile__("invlpg (%0)" :: "r"(Address) : "memory");
}

void __lidt(void* Source)
{
    __asm__ __volatile__("lidt (%0)" :: "r"(Source) : "memory");
}

void __sidt(void* Destination)
{
    __asm__ __volatile__("sidt (%0)" :: "r"(Destination) : "memory");
}

void _lgdt(void* Source)
{
    __asm__ __volatile__("lgdt (%0)" :: "r"(Source) : "memory");
}

void _sgdt(void* Destination)
{
    __asm__ __volatile__("sgdt (%0)" :: "r"(Destination) : "memory");
}

void __stosq(unsigned __int64* Destination, unsigned __int64 Data, unsigned __int64 Count)
{
    __asm__ __volatile__("rep stosq"
                         : "+D"(Destination), "+c"(Count)
                         : "a"(Data)
                         : "memory");
}

void __writecr0(unsigned __int64 Value)
{
    __asm__ __volatile__("mov %0, %%cr0" :: "r"(Value) : "memory");
}

void __writecr2(unsigned __int64 Value)
{
    __asm__ __volatile__("mov %0, %%cr2" :: "r"(Value) : "memory");
}

void __writecr3(unsigned __int64 Value)
{
    __asm__ __volatile__("mov %0, %%cr3" :: "r"(Value) : "memory");
}

void __writecr4(unsigned __int64 Value)
{
    __asm__ __volatile__("mov %0, %%cr4" :: "r"(Value) : "memory");
}

void __writedr(unsigned int Register, unsigned __int64 Value)
{
    switch (Register)
    {
    case 0: __asm__ __volatile__("mov %0, %%dr0" :: "r"(Value)); break;
    case 1: __asm__ __volatile__("mov %0, %%dr1" :: "r"(Value)); break;
    case 2: __asm__ __volatile__("mov %0, %%dr2" :: "r"(Value)); break;
    case 3: __asm__ __volatile__("mov %0, %%dr3" :: "r"(Value)); break;
    case 6: __asm__ __volatile__("mov %0, %%dr6" :: "r"(Value)); break;
    case 7: __asm__ __volatile__("mov %0, %%dr7" :: "r"(Value)); break;
    default: break;
    }
}

void _disable(void)
{
    __asm__ __volatile__("cli" ::: "memory");
}

void _enable(void)
{
    __asm__ __volatile__("sti" ::: "memory");
}

void _xsetbv(unsigned int Xcr, unsigned __int64 Value)
{
    __asm__ __volatile__("xsetbv"
                         :
                         : "c"(Xcr), "a"((unsigned int)Value), "d"((unsigned int)(Value >> 32))
                         : "memory");
}

unsigned char _BitScanForward64(unsigned long* Index, unsigned __int64 Mask)
{
    if (Mask == 0)
    {
        return 0;
    }
    *Index = (unsigned long)__builtin_ctzll(Mask);
    return 1;
}

#endif // !defined(_MSC_VER)
