//! ARM64 Early Bootstrap (`_start`, Linux Image header, EL2 -> EL1, 16-byte stack, DTB, PL011 UART).

#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use crate::hal::{ConsoleHal, CpuHal};

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
    _start:
        /* Standard 64-byte ARM64 Linux Image header (supports both QEMU -kernel Image & ELF64) */
        b 0f
        .word 0
        .quad 0x00080000        /* text_offset: 0x4000_0000 + 0x0008_0000 */
        .quad 0x01000000        /* image_size: 16 MiB reserved span for kernel + BSS */
        .quad 0x0a              /* little-endian, 4KB page size */
        .quad 0
        .quad 0
        .quad 0
        .ascii "ARM\x64"        /* Image magic @ offset 0x38 */
        .word 0
    0:
        /* Save DTB pointer passed by QEMU in x0 */
        mov x20, x0

        /* Check current Exception Level (CurrentEL[3:2]) */
        mrs x1, CurrentEL
        lsr x1, x1, #2
        cmp x1, #2
        b.eq 2f
        b 3f

    2:
        /* Drop from EL2 to EL1 with AArch64 enabled (HCR_EL2.RW = 1) */
        mov x2, #(1 << 31)
        msr hcr_el2, x2
        mov x2, #0x3c5          /* SPSR_EL2: DAIF masked, EL1h */
        msr spsr_el2, x2
        adr x2, 3f
        msr elr_el2, x2
        eret

    3:
        /* Mask interrupts, disable MMU/caches while configuring Higher-Half paging, enable FP/SIMD */
        msr daifset, #0xf
        mrs x1, sctlr_el1
        bic x1, x1, #(1 << 0)
        bic x1, x1, #(1 << 2)
        bic x1, x1, #(1 << 12)
        msr sctlr_el1, x1
        mov x1, #(1 << 20)
        msr cpacr_el1, x1
        msr tpidr_el1, xzr
        isb

        /* x19 = KERNEL_VIRT_OFFSET (0xFFFF_0000_0000_0000) to convert VMA -> PA pre-MMU */
        movz x19, #0xFFFF, lsl #48

        /* Clear .bss physically before populating boot page tables inside .bss */
        ldr x1, =__bss_start
        sub x1, x1, x19
        ldr x2, =__bss_end
        sub x2, x2, x19
    4:
        cmp x1, x2
        b.hs 5f
        str xzr, [x1], #8
        b 4b

    5:
        /* Populate temporary TTBR0 identity trampoline + permanent TTBR1 Higher-Half direct-map */
        ldr x0, =ARM64_BOOT_L0
        sub x0, x0, x19
        ldr x1, =ARM64_BOOT_L1
        sub x1, x1, x19
        orr x2, x1, #0x3                /* Valid Table descriptor */
        str x2, [x0]

        ldr x3, =ARM64_TTBR1_L0
        sub x3, x3, x19
        ldr x4, =ARM64_TTBR1_L1
        sub x4, x4, x19
        orr x5, x4, #0x3                /* Valid Table descriptor */
        str x5, [x3]

        /* L1[0] = 0x0000_0000 1GB Device-nGnRnE (AF | SH=2 | Attr0 | PXN | UXN | VALID) */
        ldr x6, =0x0060000000000601
        /* L1[1] = 0x4000_0000 1GB Normal WB (AF | SH=3 | Attr1 | UXN | VALID) */
        ldr x7, =0x0040000040000705
        str x6, [x1, #0]
        str x7, [x1, #8]
        str x6, [x4, #0]
        str x7, [x4, #8]
        /* Expand early TTBR1 direct-map up to 4 GiB RAM (L1[2..=4], non-exec PXN | UXN) */
        ldr x8, =0x0060000080000705
        str x8, [x4, #16]
        ldr x8, =0x00600000C0000705
        str x8, [x4, #24]
        ldr x8, =0x0060000100000705
        str x8, [x4, #32]

        /* Kernel W^X in TTBR1 L1[1] (0x4000_0000..0x8000_0000):
         * Populate RAM0_L2 with 512 x 2MB RW+NX blocks, then split RAM0_L2[0..4] (0x4000_0000..0x4080_0000, 8 MiB)
         * into 4KB pages in KERN_L3[0..4]: [__kernel_start..__kernel_rx_end) = EL1 RO+X, __boot_stack_guard unmapped, else RW+NX. */
        ldr x9, =ARM64_TTBR1_RAM0_L2
        sub x9, x9, x19
        ldr x10, =0x0060000040000705
        movz x11, #0x20, lsl #16
        mov x12, #512
        mov x13, x9
    6:
        str x10, [x13], #8
        add x10, x10, x11
        subs x12, x12, #1
        b.ne 6b

        ldr x5, =__boot_stack_guard
        sub x5, x5, x19
        ldr x10, =ARM64_TTBR1_KERN_L3
        sub x10, x10, x19
        ldr x11, =__kernel_start
        sub x11, x11, x19
        ldr x12, =__kernel_rx_end
        sub x12, x12, x19
        movz x13, #0x4000, lsl #16
        mov x14, #4096
        mov x15, #2048
        mov x16, x10
        ldr x17, =0x0040000000000787
        ldr x18, =0x0060000000000707
    7:
        cmp x13, x5
        b.eq 9f
        mov x8, x18
        cmp x13, x11
        b.lo 8f
        cmp x13, x12
        b.hs 8f
        mov x8, x17
    8:
        orr x8, x13, x8
        str x8, [x16]
    9:
        add x16, x16, #8
        add x13, x13, x14
        subs x15, x15, #1
        b.ne 7b

        orr x10, x10, #0x3
        str x10, [x9, #0]
        add x10, x10, x14
        str x10, [x9, #8]
        add x10, x10, x14
        str x10, [x9, #16]
        add x10, x10, x14
        str x10, [x9, #24]
        orr x9, x9, #0x3
        str x9, [x4, #8]

        /* Configure MAIR_EL1 (Attr0=Device, Attr1=Normal WB, Attr2=0x44 Write-Combining NC) & TCR_EL1 */
        movz x8, #0xFF00
        movk x8, #0x0044, lsl #16
        msr mair_el1, x8
        ldr x8, =0x00000002B5103510
        msr tcr_el1, x8
        msr ttbr0_el1, x0
        msr ttbr1_el1, x3
        dsb ish
        tlbi vmalle1is
        dsb ish
        isb

        /* Enable MMU + caches and branch to Higher-Half EL1 virtual text */
        mrs x8, sctlr_el1
        mov x9, #0x1005                 /* M (bit 0) | C (bit 2) | I (bit 12) */
        orr x8, x8, x9
        msr sctlr_el1, x8
        isb

        ldr x8, =arm64_higher_half
        br x8
        .ltorg

    .section .text, "ax"
    arm64_higher_half:
        /* Immediately unmap low identity trampoline by pointing TTBR0_EL1 to empty zero L0 table */
        ldr x1, =ARM64_ZERO_L0
        sub x1, x1, x19
        dsb ish
        msr ttbr0_el1, x1
        isb
        tlbi vmalle1is
        dsb ish
        isb

        /* 16-byte aligned Higher-Half EL1 boot stack */
        ldr x1, =__boot_stack_top
        bic x1, x1, #0xf
        mov sp, x1

        mov x0, x20
        bl arm64_kernel_entry

    .section .text.boot, "ax"
    .global arm64_ap_start
    arm64_ap_start:
        /* PSCI CPU_ON passes context_id (cpu_idx) in x0 */
        mov x20, x0
        mrs x1, CurrentEL
        lsr x1, x1, #2
        cmp x1, #2
        b.eq 20f
        b 21f
    20:
        mov x2, #(1 << 31)
        msr hcr_el2, x2
        mov x2, #0x3c5
        msr spsr_el2, x2
        adr x2, 21f
        msr elr_el2, x2
        eret
    21:
        msr daifset, #0xf
        mrs x1, sctlr_el1
        bic x1, x1, #(1 << 0)
        bic x1, x1, #(1 << 2)
        bic x1, x1, #(1 << 12)
        msr sctlr_el1, x1
        mov x1, #(1 << 20)
        msr cpacr_el1, x1
        msr tpidr_el1, xzr
        isb

        movz x19, #0xFFFF, lsl #48
        movz x8, #0xFF00
        movk x8, #0x0044, lsl #16
        msr mair_el1, x8
        ldr x8, =0x00000002B5103510
        msr tcr_el1, x8

        ldr x0, =ARM64_BOOT_L0
        sub x0, x0, x19
        ldr x3, =ARM64_TTBR1_L0
        sub x3, x3, x19
        msr ttbr0_el1, x0
        msr ttbr1_el1, x3
        dsb ish
        tlbi vmalle1is
        dsb ish
        isb

        mrs x8, sctlr_el1
        mov x9, #0x1005
        orr x8, x8, x9
        msr sctlr_el1, x8
        isb

        ldr x8, =arm64_ap_higher_half
        br x8
        .ltorg

    .section .text, "ax"
    arm64_ap_higher_half:
        ldr x1, =ARM64_ZERO_L0
        sub x1, x1, x19
        dsb ish
        msr ttbr0_el1, x1
        isb
        tlbi vmalle1is
        dsb ish
        isb

        ldr x1, =SMP_AP_STACKS
        lsl x2, x20, #3
        ldr x3, [x1, x2]
        bic x3, x3, #0xf
        mov sp, x3

        mov x0, x20
        bl arm64_ap_entry
    "#
);

#[cfg(target_arch = "aarch64")]
const MPIDR_AFFINITY_MASK: usize = 0xFF_00FF_FFFF;

static ARM64_PAN_SUPPORTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static ARM64_RNG_SUPPORTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Checks `ID_AA64MMFR1_EL1[23:20]` (`FEAT_PAN`) and `ID_AA64ISAR0_EL1[63:60]` (`FEAT_RNG`) on the
/// current core; clears `SCTLR_EL1.SPAN` so exceptions enter EL1 with PAN active and executes `msr pan, #1`.
pub fn init_pan_on_current_cpu() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Reading `ID_AA64MMFR1_EL1`/`ID_AA64ISAR0_EL1` and enabling ARMv8.1 PAN when hardware supports it.
    unsafe {
        let mmfr1: u64;
        asm!("mrs {0}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack));
        if ((mmfr1 >> 20) & 0xF) != 0 {
            let mut sctlr: u64;
            asm!("mrs {0}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
            sctlr &= !(1u64 << 23); // SCTLR_EL1.SPAN = 0 -> auto-set PAN=1 on exception to EL1
            asm!(
                "msr sctlr_el1, {0}",
                "isb",
                ".arch armv8.1-a",
                "msr pan, #1",
                ".arch armv8-a",
                "isb",
                in(reg) sctlr,
                options(nomem, nostack)
            );
            ARM64_PAN_SUPPORTED.store(true, core::sync::atomic::Ordering::Release);
        }
        let isar0: u64;
        asm!("mrs {0}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack));
        if ((isar0 >> 60) & 0xF) != 0 {
            ARM64_RNG_SUPPORTED.store(true, core::sync::atomic::Ordering::Release);
        }
    }
}

#[inline]
pub fn pan_supported() -> bool {
    ARM64_PAN_SUPPORTED.load(core::sync::atomic::Ordering::Acquire)
}

#[inline]
pub fn rng_supported() -> bool {
    ARM64_RNG_SUPPORTED.load(core::sync::atomic::Ordering::Acquire)
}

/// RAII guard temporarily clearing `PSTATE.PAN` during validated uaccess copies on ARMv8.1+ CPUs.
/// Safe no-op on ARMv8.0 CPUs lacking PAN (e.g., Cortex-A53) or nested `PanGuard` scopes.
pub struct Arm64PanGuard {
    #[cfg(target_arch = "aarch64")]
    restore_pan: bool,
}

impl Arm64PanGuard {
    #[inline]
    pub fn new() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if pan_supported() {
                let pan_val: u64;
                // SAFETY: `pan_supported()` confirmed `ID_AA64MMFR1_EL1.PAN != 0`.
                unsafe {
                    asm!("mrs {0}, S3_0_C4_C2_3", out(reg) pan_val, options(nomem, nostack));
                    if (pan_val & (1u64 << 22)) != 0 {
                        asm!(
                            ".arch armv8.1-a",
                            "msr pan, #0",
                            ".arch armv8-a",
                            "isb",
                            options(nomem, nostack)
                        );
                        return Self { restore_pan: true };
                    }
                }
            }
            Self { restore_pan: false }
        }
        #[cfg(not(target_arch = "aarch64"))]
        Self {}
    }
}

impl Drop for Arm64PanGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        if self.restore_pan {
            // SAFETY: Restores `PSTATE.PAN = 1` on exit of uaccess scope on PAN-capable ARMv8.1+ CPUs.
            unsafe {
                asm!(
                    ".arch armv8.1-a",
                    "msr pan, #1",
                    ".arch armv8-a",
                    "isb",
                    options(nomem, nostack)
                );
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn arm64_ap_entry(cpu_idx: usize) -> ! {
    init_pan_on_current_cpu();
    let hw_id = {
        #[cfg(target_arch = "aarch64")]
        {
            let mpidr: usize;
            // SAFETY: Reading MPIDR_EL1 on secondary core (preserving Aff3..Aff0).
            unsafe { asm!("mrs {0}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)); }
            mpidr & MPIDR_AFFINITY_MASK
        }
        #[cfg(not(target_arch = "aarch64"))]
        cpu_idx
    };
    crate::generic::proc::percpu::init_secondary_cpu(cpu_idx, hw_id);
    <crate::arch::arm64::Arm64Interrupt as crate::hal::InterruptHal>::init_secondary_controller();
    crate::generic::proc::secondary_cpu_main(cpu_idx);
}

#[no_mangle]
pub extern "C" fn arm64_kernel_entry(dtb_ptr: usize) -> ! {
    init_pan_on_current_cpu();
    crate::generic::main::early_boot_handoff(
        dtb_ptr,
        0x4000_0000,
        &[0x4800_0000, 0x4400_0000, 0x4100_0000],
    );
}

pub struct Arm64Console;

impl ConsoleHal for Arm64Console {
    fn early_putc(c: u8) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Memory-mapped I/O access to PL011 UART registers probed from FDT (defaulting to QEMU virt).
        unsafe {
            let base = crate::hal::phys_to_virt(crate::generic::fdt::uart_paddr());
            let fr = (base + 0x18) as *const u32;
            let dr = base as *mut u8;
            while (core::ptr::read_volatile(fr) & (1 << 5)) != 0 {}
            core::ptr::write_volatile(dr, c);
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = c;
    }
}

pub struct Arm64Cpu;

impl CpuHal for Arm64Cpu {
    const ARCH_NAME: &'static str = "arm64";

    fn cpu_id() -> usize {
        #[cfg(target_arch = "aarch64")]
        {
            let p = Self::percpu_ptr();
            if p as u64 >= crate::hal::KERNEL_VIRT_OFFSET {
                // SAFETY: `p` is a valid element of static `PER_CPU`.
                return unsafe { (*(p as *const crate::generic::proc::PerCpu)).cpu_index };
            }
            let mpidr: usize;
            // SAFETY: Reading MPIDR_EL1 before `PerCpu` initialization (preserving Aff3..Aff0).
            unsafe {
                asm!("mrs {0}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
            }
            mpidr & MPIDR_AFFINITY_MASK
        }
        #[cfg(not(target_arch = "aarch64"))]
        0
    }

    fn percpu_ptr() -> usize {
        #[cfg(target_arch = "aarch64")]
        {
            let v: usize;
            // SAFETY: Reading core-local `TPIDR_EL1`.
            unsafe { asm!("mrs {0}, tpidr_el1", out(reg) v, options(nomem, nostack)); }
            v
        }
        #[cfg(not(target_arch = "aarch64"))]
        0
    }

    fn set_percpu_ptr(ptr: usize) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Installing core-local `&PerCpu` pointer in `TPIDR_EL1`.
        unsafe { asm!("msr tpidr_el1, {0}", "isb", in(reg) ptr, options(nomem, nostack)); }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = ptr;
    }

    fn start_secondary_cpu(cpu_idx: usize, hw_id: usize) -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            extern "C" {
                fn arm64_ap_start();
            }
            let _ = crate::generic::proc::percpu::alloc_ap_stack(cpu_idx);
            let entry_pa = (arm64_ap_start as *const () as usize as u64)
                .wrapping_sub(crate::hal::KERNEL_VIRT_OFFSET);
            let use_smc = crate::generic::sysinfo::hw_summary().psci_smc;
            let psci_fn: u64 = 0xC400_0003; // PSCI CPU_ON (64-bit)
            let ret: isize;
            // SAFETY: Synchronizing AP stack table to memory and invoking PSCI CPU_ON conduit.
            unsafe {
                asm!("dsb sy", options(nostack));
                if use_smc {
                    asm!(
                        "smc #0",
                        inout("x0") psci_fn => ret,
                        in("x1") hw_id as u64,
                        in("x2") entry_pa,
                        in("x3") cpu_idx as u64,
                        options(nostack)
                    );
                } else {
                    asm!(
                        "hvc #0",
                        inout("x0") psci_fn => ret,
                        in("x1") hw_id as u64,
                        in("x2") entry_pa,
                        in("x3") cpu_idx as u64,
                        options(nostack)
                    );
                }
            }
            if ret != 0 {
                return false;
            }
            for _ in 0..5_000_000 {
                if crate::generic::proc::percpu::PER_CPU[cpu_idx]
                    .online
                    .load(core::sync::atomic::Ordering::Acquire)
                {
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = (cpu_idx, hw_id);
            false
        }
    }

    fn send_resched_ipi(target_hw_id: usize) {
        crate::arch::arm64::trap::send_sgi_ipi(target_hw_id, 0);
    }

    fn monotonic_ns() -> u64 {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Reading ARM64 virtual counter (CNTVCT_EL0) & timer frequency (CNTFRQ_EL0).
        unsafe {
            let cnt: u64;
            let mut freq: u64;
            asm!("mrs {0}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
            asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
            if freq == 0 {
                freq = 62_500_000;
            }
            ((cnt as u128 * 1_000_000_000u128) / (freq as u128)) as u64
        }
        #[cfg(not(target_arch = "aarch64"))]
        0
    }

    fn hw_random_u64() -> Option<u64> {
        #[cfg(target_arch = "aarch64")]
        {
            if !rng_supported() {
                return None;
            }
            // SAFETY: `rng_supported()` confirmed `ID_AA64ISAR0_EL1.RNDR != 0`; `cset ne` verifies `NZCV.Z == 0`.
            unsafe {
                for _ in 0..4 {
                    let val: u64;
                    let ok: u32;
                    asm!(
                        "mrs {val}, S3_3_C2_C4_0",
                        "cset {ok:w}, ne",
                        val = out(reg) val,
                        ok = out(reg) ok,
                        options(nomem, nostack)
                    );
                    if ok != 0 {
                        return Some(val);
                    }
                }
            }
            None
        }
        #[cfg(not(target_arch = "aarch64"))]
        None
    }

    fn halt() -> ! {
        loop {
            #[cfg(target_arch = "aarch64")]
            // SAFETY: WFI halts core cleanly.
            unsafe {
                asm!("wfi", options(nomem, nostack));
            }
            #[cfg(not(target_arch = "aarch64"))]
            loop {}
        }
    }

    fn reboot() -> ! {
        #[cfg(target_arch = "aarch64")]
        {
            let use_smc = crate::generic::sysinfo::hw_summary().psci_smc;
            let psci_fn: u64 = 0x8400_0009; // PSCI SYSTEM_RESET
            // SAFETY: Invoking ARM PSCI SYSTEM_RESET via configured firmware conduit.
            unsafe {
                asm!("dsb sy", options(nostack));
                if use_smc {
                    asm!(
                        "smc #0",
                        inout("x0") psci_fn => _,
                        in("x1") 0u64,
                        in("x2") 0u64,
                        in("x3") 0u64,
                        options(nostack)
                    );
                } else {
                    asm!(
                        "hvc #0",
                        inout("x0") psci_fn => _,
                        in("x1") 0u64,
                        in("x2") 0u64,
                        in("x3") 0u64,
                        options(nostack)
                    );
                }
            }
        }
        Self::halt()
    }

    fn wait_for_interrupt() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Low-power WFI idle sleep.
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }

    fn enable_irq() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Unmasking IRQ in DAIF.
        unsafe {
            asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Masking IRQ in DAIF.
        unsafe {
            asm!("msr daifset, #2", options(nomem, nostack));
        }
    }

    fn is_irq_enabled() -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            let daif: usize;
            // SAFETY: Reading DAIF interrupt mask bits.
            unsafe {
                asm!("mrs {0}, daif", out(reg) daif, options(nomem, nostack));
            }
            (daif & (1 << 7)) == 0
        }
        #[cfg(not(target_arch = "aarch64"))]
        false
    }
}
