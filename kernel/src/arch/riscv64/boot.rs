//! RISC-V 64-bit Early Bootstrap (OpenSBI S-mode @ 0x80200000, a0=hartid, a1=dtb_ptr, NS16550A/SBI UART).

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use crate::hal::{ConsoleHal, CpuHal};

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
    _start:
        /* OpenSBI enters S-mode at PA 0x80200000 with MMU off: a0 = hartid, a1 = dtb_ptr.
           OpenSBI leaves its scratch address in `tp`, so clear `tp` before entering Rust. */
        csrci sstatus, 2
        mv tp, zero
        mv s0, a0
        mv s1, a1

        /* Clear Higher-Half-linked .bss using physical addresses (relocated via 64-bit literal pool) */
        ld s2, .L_virt_off
        ld t0, .L_bss_start
        sub t0, t0, s2
        ld t1, .L_bss_end
        sub t1, t1, s2
    1:
        bgeu t0, t1, 2f
        sd zero, 0(t0)
        addi t0, t0, 8
        j 1b

    2:
        /* Populate RISCV64_L2 physically:
         * - L2[2]         = temporary 1GB identity trampoline @ PA 0x8000_0000 (V|R|W|X|A|D = 0xCF)
         * - L2[256]       = permanent 1GB MMIO direct-map     @ PA 0x0000_0000 (V|R|W|G|A|D = 0xE7)
         * - L2[258]       = permanent 1GB Kernel RAM direct   @ PA 0x8000_0000 (V|R|W|X|G|A|D = 0xEF)
         * - L2[259..=261] = early 3GB RAM direct extension    @ 0xC000_0000..0x1_8000_0000 (non-exec 0xE7)
         */
        ld t0, .L_boot_l2
        sub t0, t0, s2

        li t1, (0x80000 << 10) | 0xCF
        sd t1, 16(t0)

        li t5, 2048
        add t5, t5, t0
        li t1, 0xE7
        sd t1, 0(t5)
        li t1, (0x80000 << 10) | 0xEF
        sd t1, 16(t5)
        li t1, (0xC0000 << 10) | 0xE7
        sd t1, 24(t5)
        li t1, (0x100000 << 10) | 0xE7
        sd t1, 32(t5)
        li t1, (0x140000 << 10) | 0xE7
        sd t1, 40(t5)

        /* Enable Sv39 MMU and jump to Higher-Half virtual text */
        srli t2, t0, 12
        li t3, 8
        slli t3, t3, 60
        or t2, t2, t3
        csrw satp, t2
        sfence.vma zero, zero

        ld sp, .L_stack_top
        andi sp, sp, -16
        ld t4, .L_higher_half
        jr t4

    .balign 8
    .L_virt_off:    .quad 0xFFFFFFC000000000
    .L_bss_start:   .quad __bss_start
    .L_bss_end:     .quad __bss_end
    .L_boot_l2:     .quad RISCV64_L2
    .L_stack_top:   .quad __boot_stack_top
    .L_higher_half: .quad riscv64_higher_half

    .section .text, "ax"
    riscv64_higher_half:
        /* Unmap temporary low identity trampoline L2[2] before entering Rust kernel */
        la t0, RISCV64_L2
        sd zero, 16(t0)
        sfence.vma zero, zero

        mv a0, s0
        mv a1, s1
        tail riscv64_kernel_entry

    .section .text.boot, "ax"
    .global riscv64_ap_start
    riscv64_ap_start:
        /* OpenSBI HSM enters S-mode with MMU off: a0 = hartid, a1 = opaque (cpu_idx) */
        csrci sstatus, 2
        mv tp, zero
        mv s0, a0
        mv s1, a1

        ld s2, .L_ap_virt_off
        ld t0, .L_ap_l2
        sub t0, t0, s2
        srli t2, t0, 12
        li t3, 8
        slli t3, t3, 60
        or t2, t2, t3
        fence rw, rw
        csrw satp, t2
        sfence.vma zero, zero

        ld t1, .L_ap_stacks
        slli t2, s1, 3
        add t1, t1, t2
        ld sp, 0(t1)
        andi sp, sp, -16
        ld t4, .L_ap_higher_half
        jr t4

    .balign 8
    .L_ap_virt_off:    .quad 0xFFFFFFC000000000
    .L_ap_l2:          .quad RISCV64_AP_L2
    .L_ap_stacks:      .quad SMP_AP_STACKS
    .L_ap_higher_half: .quad riscv64_ap_higher_half

    .section .text, "ax"
    riscv64_ap_higher_half:
        la t0, RISCV64_L2
        ld t1, .L_ap_virt_off_hi
        sub t0, t0, t1
        srli t0, t0, 12
        li t3, 8
        slli t3, t3, 60
        or t0, t0, t3
        csrw satp, t0
        sfence.vma zero, zero

        mv a0, s0
        mv a1, s1
        tail riscv64_ap_entry

    .balign 8
    .L_ap_virt_off_hi: .quad 0xFFFFFFC000000000

    .section .rodata, "a"
    .balign 8
    .global RISCV64_AP_START_PA
    RISCV64_AP_START_PA:
        .quad riscv64_ap_start
    "#
);

static mut BOOT_HARTID: usize = 0;

/// S-mode kernel global pointer captured during early boot and restored on U-mode traps.
#[no_mangle]
pub static RISCV64_KERNEL_GP: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn riscv64_kernel_entry(hartid: usize, dtb_ptr: usize) -> ! {
    // SAFETY: Single-core early boot hartid and kernel `gp` preservation.
    unsafe {
        BOOT_HARTID = hartid;
        #[cfg(target_arch = "riscv64")]
        {
            let gp: usize;
            asm!("mv {0}, gp", out(reg) gp, options(nomem, nostack));
            RISCV64_KERNEL_GP.store(gp, core::sync::atomic::Ordering::Release);
        }
    }

    crate::generic::main::early_boot_handoff(
        dtb_ptr,
        0x8000_0000,
        &[0x9020_0000, 0x8400_0000, 0x8200_0000],
    );
}

#[no_mangle]
pub extern "C" fn riscv64_ap_entry(hartid: usize, cpu_idx: usize) -> ! {
    crate::generic::proc::percpu::init_secondary_cpu(cpu_idx, hartid);
    <crate::arch::riscv64::Riscv64Interrupt as crate::hal::InterruptHal>::init_secondary_controller();
    crate::generic::proc::secondary_cpu_main(cpu_idx);
}

pub struct Riscv64Console;

impl ConsoleHal for Riscv64Console {
    fn early_putc(c: u8) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Writing NS16550A TX holding register probed from FDT (defaulting to QEMU virt 0x1000_0000).
        unsafe {
            let base = crate::hal::phys_to_virt(crate::generic::fdt::uart_paddr());
            let lsr = (base + 5) as *const u8;
            let thr = base as *mut u8;
            while (core::ptr::read_volatile(lsr) & (1 << 5)) == 0 {}
            core::ptr::write_volatile(thr, c);
        }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = c;
    }
}

pub struct Riscv64Cpu;

impl CpuHal for Riscv64Cpu {
    const ARCH_NAME: &'static str = "riscv64";

    fn cpu_id() -> usize {
        let p = Self::percpu_ptr();
        if p as u64 >= crate::hal::KERNEL_VIRT_OFFSET {
            // SAFETY: `p` is a valid element of static `PER_CPU`.
            return unsafe { (*(p as *const crate::generic::proc::PerCpu)).cpu_index };
        }
        // SAFETY: Early boot fallback before `PerCpu` initialization.
        unsafe { BOOT_HARTID }
    }

    fn percpu_ptr() -> usize {
        #[cfg(target_arch = "riscv64")]
        {
            let v: usize;
            // SAFETY: Reading `tp` core-local register in S-mode.
            unsafe { asm!("mv {0}, tp", out(reg) v, options(nomem, nostack)); }
            v
        }
        #[cfg(not(target_arch = "riscv64"))]
        0
    }

    fn set_percpu_ptr(ptr: usize) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Writing `tp` core-local register in S-mode.
        unsafe { asm!("mv tp, {0}", in(reg) ptr, options(nomem, nostack)); }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = ptr;
    }

    fn monotonic_ns() -> u64 {
        let hz = crate::generic::fdt::riscv_timebase_hz().max(1);
        let ticks = crate::arch::riscv64::trap::get_time();
        ((ticks as u128 * 1_000_000_000u128) / (hz as u128)) as u64
    }

    fn start_secondary_cpu(cpu_idx: usize, hw_id: usize) -> bool {
        #[cfg(target_arch = "riscv64")]
        {
            extern "C" {
                static RISCV64_AP_START_PA: u64;
            }
            let _ = crate::generic::proc::percpu::alloc_ap_stack(cpu_idx);
            crate::arch::riscv64::Riscv64Mmu::prepare_ap_pgtable();
            // SAFETY: Reading 64-bit physical entry address placed in `.rodata` (`R_RISCV_64`).
            let start_pa = unsafe { core::ptr::read(&raw const RISCV64_AP_START_PA) as usize };
            let err: isize;
            // SAFETY: Invoking OpenSBI HSM hart_start (EID 0x48534D, FID 0).
            unsafe {
                asm!("fence rw, rw", options(nostack));
                asm!(
                    "ecall",
                    in("a7") 0x48534Dusize,
                    in("a6") 0usize,
                    inout("a0") hw_id => err,
                    in("a1") start_pa,
                    in("a2") cpu_idx,
                    options(nostack)
                );
            }
            if err != 0 {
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
        #[cfg(not(target_arch = "riscv64"))]
        {
            let _ = (cpu_idx, hw_id);
            false
        }
    }

    fn send_resched_ipi(target_hw_id: usize) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Sending Supervisor IPI via OpenSBI sPI extension (EID 0x735049, FID 0).
        unsafe {
            let mask = 1usize << (target_hw_id & 63);
            asm!(
                "fence rw, rw",
                "ecall",
                in("a7") 0x735049usize,
                in("a6") 0usize,
                in("a0") mask,
                in("a1") 0usize,
                options(nostack)
            );
        }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = target_hw_id;
    }

    fn halt() -> ! {
        loop {
            #[cfg(target_arch = "riscv64")]
            // SAFETY: Halting hart in idle loop.
            unsafe {
                asm!("wfi", options(nomem, nostack));
            }
            #[cfg(not(target_arch = "riscv64"))]
            loop {}
        }
    }

    fn reboot() -> ! {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Invoking OpenSBI SRST system reset (cold reboot) with legacy EID=8 fallback.
        unsafe {
            asm!(
                "ecall",
                in("a7") 0x5352_5354usize, // OpenSBI SRST extension
                in("a6") 0usize,           // FID 0: sbi_system_reset
                inout("a0") 1usize => _,   // reset_type = 1 (cold reboot)
                inout("a1") 0usize => _,   // reset_reason = 0 (no reason)
                options(nostack)
            );
            asm!(
                "ecall",
                in("a7") 8usize,           // Legacy SBI shutdown/reset fallback
                inout("a0") 0usize => _,
                lateout("a1") _,
                options(nostack)
            );
        }
        Self::halt()
    }

    fn wait_for_interrupt() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Low-power WFI wait.
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }

    fn enable_irq() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Enabling SIE in sstatus.
        unsafe {
            asm!("csrsi sstatus, 2", options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Disabling SIE in sstatus.
        unsafe {
            asm!("csrci sstatus, 2", options(nomem, nostack));
        }
    }

    fn is_irq_enabled() -> bool {
        #[cfg(target_arch = "riscv64")]
        {
            let sstatus: usize;
            // SAFETY: Reading sstatus CSR.
            unsafe {
                asm!("csrr {0}, sstatus", out(reg) sstatus, options(nomem, nostack));
            }
            (sstatus & (1 << 1)) != 0
        }
        #[cfg(not(target_arch = "riscv64"))]
        false
    }
}
