//! ARM64 Interrupt, Exception and Timer handling.

#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use crate::hal::InterruptHal;
use crate::kprintln;

#[inline]
fn gicd_base() -> usize {
    crate::hal::phys_to_virt(crate::generic::fdt::gicd_paddr())
}

#[inline]
fn gicc_base() -> usize {
    crate::hal::phys_to_virt(crate::generic::fdt::gicc_paddr())
}

/// Encodes an `ICC_SGI1R_EL1` target value from full ARMv8 `MPIDR_EL1` affinity bits and `sgi_id`.
#[inline]
pub const fn encode_icc_sgi1r(target_mpidr: u64, sgi_id: u32) -> u64 {
    let aff0 = target_mpidr & 0xFF;
    let aff1 = (target_mpidr >> 8) & 0xFF;
    let aff2 = (target_mpidr >> 16) & 0xFF;
    let aff3 = (target_mpidr >> 32) & 0xFF;
    let rs = (aff0 >> 4) & 0xF;
    let target_list = 1u64 << (aff0 & 0xF);
    (aff3 << 48)
        | (rs << 44)
        | (aff2 << 32)
        | (((sgi_id & 0xF) as u64) << 24)
        | (aff1 << 16)
        | target_list
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn mpidr_to_gicr_affinity(mpidr: u64) -> u32 {
    let aff012 = (mpidr & 0x00FF_FFFF) as u32;
    let aff3 = ((mpidr >> 32) & 0xFF) as u32;
    (aff3 << 24) | aff012
}

#[cfg(target_arch = "aarch64")]
unsafe fn find_self_gicr_rd_base() -> Option<usize> {
    let gicr_pa = crate::generic::fdt::gicr_paddr();
    if gicr_pa == 0 {
        return None;
    }
    let raw_sz = crate::generic::fdt::gicr_size() as usize;
    let max_sz = if raw_sz >= 0x2_0000 { raw_sz } else { 1024 * 1024 };
    let base = crate::hal::phys_to_virt(gicr_pa);
    let mpidr: u64;
    asm!("mrs {0}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
    let target_aff = mpidr_to_gicr_affinity(mpidr);

    let mut off = 0usize;
    while off.saturating_add(0x2_0000) <= max_sz {
        let typer = core::ptr::read_volatile((base + off + 0x08) as *const u64);
        if ((typer >> 32) as u32) == target_aff {
            return Some(base + off);
        }
        if (typer & (1 << 4)) != 0 {
            break;
        }
        let step = if (typer & (1 << 1)) != 0 { 0x4_0000 } else { 0x2_0000 };
        off = off.saturating_add(step);
    }
    None
}

#[cfg(target_arch = "aarch64")]
unsafe fn gicv3_init_percpu_redistributor() {
    if let Some(rd_base) = find_self_gicr_rd_base() {
        let waker_ptr = (rd_base + 0x14) as *mut u32;
        let waker = core::ptr::read_volatile(waker_ptr) & !(1u32 << 1);
        core::ptr::write_volatile(waker_ptr, waker);
        for _ in 0..1_000_000usize {
            if (core::ptr::read_volatile(waker_ptr) & (1u32 << 2)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let sgi_base = rd_base + 0x1_0000;
        let igroupr0 = (sgi_base + 0x0080) as *mut u32;
        let igrpmodr0 = (sgi_base + 0x0D00) as *mut u32;
        let mask = (1u32 << 30) | (1u32 << 0);
        core::ptr::write_volatile(igroupr0, core::ptr::read_volatile(igroupr0) | mask);
        core::ptr::write_volatile(igrpmodr0, core::ptr::read_volatile(igrpmodr0) & !mask);
        core::ptr::write_volatile((sgi_base + 0x0400) as *mut u8, 0x80);
        core::ptr::write_volatile((sgi_base + 0x0400 + 30) as *mut u8, 0x80);
        core::ptr::write_volatile((sgi_base + 0x0100) as *mut u32, mask);
    }
    let sre: u64;
    asm!("mrs {0}, icc_sre_el1", out(reg) sre, options(nomem, nostack));
    asm!("msr icc_sre_el1, {0}", "isb", in(reg) sre | 1, options(nostack));
    asm!("msr icc_pmr_el1, {0}", in(reg) 0xFFu64, options(nomem, nostack));
    asm!("msr icc_igrpen1_el1, {0}", "isb", in(reg) 1u64, options(nostack));
}

pub struct Arm64Interrupt;

impl InterruptHal for Arm64Interrupt {
    fn init_controller() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Initializing VBAR_EL1, GICv2 or GICv3 distributor/redistributor/CPU-IF and Generic Timer.
        unsafe {
            extern "C" {
                static arm64_vector_table: u8;
            }
            let vbar = &arm64_vector_table as *const u8 as u64;
            asm!("msr vbar_el1, {0}", in(reg) vbar, options(nomem, nostack));

            let gicd = gicd_base();
            let gic_v3 = crate::generic::fdt::gic_version() == 3;
            if gic_v3 {
                core::ptr::write_volatile(gicd as *mut u32, (1u32 << 4) | (1u32 << 1));
                asm!("dsb sy", "isb", options(nostack));
                gicv3_init_percpu_redistributor();
            } else {
                let gicc = gicc_base();
                core::ptr::write_volatile(gicd as *mut u32, 1);
                core::ptr::write_volatile((gicd + 0x100) as *mut u32, (1 << 30) | (1 << 0));

                core::ptr::write_volatile((gicc + 0x004) as *mut u32, 0xFF);
                core::ptr::write_volatile(gicc as *mut u32, 1);
            }

            Self::schedule_timer_ns(2_000_000);
            asm!("msr cntp_ctl_el0, {0}", in(reg) 1u64, options(nomem, nostack));
        }

        if crate::generic::fdt::gic_version() == 3 {
            kprintln!(
                "[arm64] GICv3 (GICD={:#x}, GICR={:#x}) and Generic Timer initialized successfully.",
                crate::generic::fdt::gicd_paddr(),
                crate::generic::fdt::gicr_paddr()
            );
        } else {
            kprintln!(
                "[arm64] GICv2 (GICD={:#x}, GICC={:#x}) and Generic Timer initialized successfully.",
                crate::generic::fdt::gicd_paddr(),
                crate::generic::fdt::gicc_paddr()
            );
        }
        if crate::arch::arm64::pan_supported() {
            kprintln!("[arm64] FEAT_PAN enabled");
        }
    }

    fn init_secondary_controller() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Programming per-CPU VBAR_EL1, GICv2 or GICv3 redistributor/CPU-IF, and Generic Timer.
        unsafe {
            extern "C" {
                static arm64_vector_table: u8;
            }
            let vbar = &arm64_vector_table as *const u8 as u64;
            asm!("msr vbar_el1, {0}", in(reg) vbar, options(nomem, nostack));

            if crate::generic::fdt::gic_version() == 3 {
                gicv3_init_percpu_redistributor();
            } else {
                let gicd = gicd_base();
                let gicc = gicc_base();
                core::ptr::write_volatile((gicd + 0x100) as *mut u32, (1 << 30) | (1 << 0));
                core::ptr::write_volatile((gicc + 0x004) as *mut u32, 0xFF);
                core::ptr::write_volatile(gicc as *mut u32, 1);
            }

            Self::schedule_timer_ns(2_000_000);
            asm!("msr cntp_ctl_el0, {0}", in(reg) 1u64, options(nomem, nostack));
        }
    }

    fn schedule_timer_ns(delta_ns: u64) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Programming ARM Generic Timer physical countdown interval.
        unsafe {
            let clamped = delta_ns.clamp(250_000, 2_000_000);
            let mut freq: u64;
            asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
            if freq == 0 {
                freq = 62_500_000;
            }
            let interval = ((clamped as u128 * freq as u128) / 1_000_000_000u128).max(1) as u64;
            asm!("msr cntp_tval_el0, {0}", in(reg) interval, options(nomem, nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = delta_ns;
    }

    fn enable_irq_line(irq: u32) {
        let reg_idx = (irq / 32) as usize;
        let bit = irq % 32;
        let gicd = gicd_base();
        let gic_v3 = crate::generic::fdt::gic_version() == 3;
        // SAFETY: Routing SPIs to CPU 0 (`GICD_ITARGETSR` on v2, `GICD_IROUTER` on v3) and enabling line.
        unsafe {
            if gic_v3 {
                if irq >= 32 {
                    let igroupr = (gicd + 0x0080 + reg_idx * 4) as *mut u32;
                    core::ptr::write_volatile(igroupr, core::ptr::read_volatile(igroupr) | (1 << bit));
                    core::ptr::write_volatile((gicd + 0x0400 + irq as usize) as *mut u8, 0x80);
                    let cpu0_mpidr = (crate::generic::proc::percpu::PER_CPU[0]
                        .hw_id
                        .load(core::sync::atomic::Ordering::Acquire) as u64)
                        & 0xFF_00FF_FFFF;
                    let irouter = (gicd + 0x6000 + (irq as usize) * 8) as *mut u64;
                    core::ptr::write_volatile(irouter, cpu0_mpidr);
                    let isenabler = (gicd + 0x100 + reg_idx * 4) as *mut u32;
                    core::ptr::write_volatile(isenabler, 1 << bit);
                } else {
                    #[cfg(target_arch = "aarch64")]
                    if let Some(rd_base) = find_self_gicr_rd_base() {
                        let sgi_base = rd_base + 0x1_0000;
                        let igroupr0 = (sgi_base + 0x0080) as *mut u32;
                        core::ptr::write_volatile(igroupr0, core::ptr::read_volatile(igroupr0) | (1 << bit));
                        core::ptr::write_volatile((sgi_base + 0x0400 + irq as usize) as *mut u8, 0x80);
                        core::ptr::write_volatile((sgi_base + 0x0100) as *mut u32, 1 << bit);
                    }
                }
                return;
            }
            if irq >= 32 {
                let target_reg = (gicd + 0x800 + (irq as usize / 4) * 4) as *mut u32;
                let shift = (irq % 4) * 8;
                let mut val = core::ptr::read_volatile(target_reg);
                val = (val & !(0xFF << shift)) | (0x01 << shift);
                core::ptr::write_volatile(target_reg, val);
            }
            let isenabler = (gicd + 0x100 + reg_idx * 4) as *mut u32;
            core::ptr::write_volatile(isenabler, 1 << bit);
        }
    }

    fn disable_irq_line(irq: u32) {
        let reg_idx = (irq / 32) as usize;
        let bit = irq % 32;
        let gicd = gicd_base();
        let gic_v3 = crate::generic::fdt::gic_version() == 3;
        // SAFETY: Writing `GICD_ICENABLER` (or `GICR_ICENABLER0` for GICv3 local PPIs/SGIs).
        unsafe {
            if gic_v3 && irq < 32 {
                #[cfg(target_arch = "aarch64")]
                if let Some(rd_base) = find_self_gicr_rd_base() {
                    let sgi_base = rd_base + 0x1_0000;
                    core::ptr::write_volatile((sgi_base + 0x0180) as *mut u32, 1 << bit);
                }
                return;
            }
            let icenabler = (gicd + 0x180 + reg_idx * 4) as *mut u32;
            core::ptr::write_volatile(icenabler, 1 << bit);
        }
    }
}

#[inline]
pub fn send_sgi_ipi(target_hw_id: usize, sgi_id: u32) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Triggers target core SGI via `ICC_SGI1R_EL1` (GICv3) or `GICD_SGIR` (GICv2).
    unsafe {
        if crate::generic::fdt::gic_version() == 3 {
            let val = encode_icc_sgi1r(target_hw_id as u64, sgi_id);
            asm!(
                "dsb ishst",
                "msr icc_sgi1r_el1, {0}",
                "isb",
                in(reg) val,
                options(nostack)
            );
        } else {
            let mask = 1u32 << (target_hw_id & 7);
            let sgir = (gicd_base() + 0xF00) as *mut u32;
            asm!("dsb ishst", options(nostack));
            core::ptr::write_volatile(sgir, (mask << 16) | (sgi_id & 0xF));
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (target_hw_id, sgi_id);
}

#[inline]
unsafe fn finish_eoir(gic_v3: bool, eoir_reg: *mut u32, iar: u32) {
    if gic_v3 {
        #[cfg(target_arch = "aarch64")]
        asm!(
            "msr icc_eoir1_el1, {0}",
            "isb",
            in(reg) iar as u64,
            options(nostack)
        );
        #[cfg(not(target_arch = "aarch64"))]
        let _ = iar;
    } else {
        core::ptr::write_volatile(eoir_reg, iar);
    }
}

#[no_mangle]
pub extern "C" fn arm64_irq_dispatch() {
    // SAFETY: Reading and acknowledging GIC interrupt (GICv3 sysregs or GICv2 GICC MMIO).
    unsafe {
        let gic_v3 = crate::generic::fdt::gic_version() == 3;
        let (eoir_reg, iar, irq_id): (*mut u32, u32, u32) = if gic_v3 {
            #[cfg(target_arch = "aarch64")]
            {
                let v: u64;
                asm!("mrs {0}, icc_iar1_el1", "dsb sy", out(reg) v, options(nostack));
                let id = (v as u32) & 0xFF_FFFF;
                (core::ptr::null_mut(), id, id)
            }
            #[cfg(not(target_arch = "aarch64"))]
            (core::ptr::null_mut(), 1023, 1023)
        } else {
            let gicc = gicc_base();
            let iar_reg = (gicc + 0x00C) as *const u32;
            let eoir = (gicc + 0x010) as *mut u32;
            let raw = core::ptr::read_volatile(iar_reg);
            (eoir, raw, raw & 0x3FF)
        };
        if irq_id >= 1020 {
            return;
        }

        if irq_id < 16 {
            finish_eoir(gic_v3, eoir_reg, iar);
            crate::generic::proc::on_ipi_reschedule();
            crate::generic::proc::sync_asid_generation_if_needed();
            return;
        } else if irq_id == 30 {
            Arm64Interrupt::schedule_timer_ns(crate::generic::proc::next_timer_delta_ns());
            // Acknowledge timer IRQ before preempting so the next thread is not masked.
            finish_eoir(gic_v3, eoir_reg, iar);
            crate::generic::proc::on_timer_interrupt();
            crate::generic::proc::sync_asid_generation_if_needed();
            return;
        } else {
            let _irq_ctx = crate::generic::synch::enter_irq_context();
            Arm64Interrupt::disable_irq_line(irq_id);
            crate::generic::ddi::dispatch_hardware_irq(irq_id);
        }

        finish_eoir(gic_v3, eoir_reg, iar);
        crate::generic::proc::sync_asid_generation_if_needed();
    }
}

#[no_mangle]
pub extern "C" fn arm64_fault_handler(esr: u64, far: u64, elr: u64, lr: u64, sp_el0: u64, spsr: u64) -> ! {
    let from_el0 = (spsr & 0xF) == 0;
    let mut task_buf = [0u8; 32];
    let mut task_len = 0usize;
    let mut thread_name = "?";
    if let Some(th) = crate::generic::proc::SCHEDULER.try_lock().and_then(|s| s.current_thread()) {
        if let Some(g) = th.try_lock() {
            thread_name = g.name;
            let raw = match g.task.as_ref() {
                Some(tk) => {
                    let mut tmp = [0u8; 32];
                    let s = tk.try_display_name(&mut tmp);
                    let n = s.len().min(task_buf.len());
                    task_buf[..n].copy_from_slice(&s.as_bytes()[..n]);
                    n
                }
                None => {
                    task_buf[0] = b'-';
                    1
                }
            };
            task_len = raw;
        }
    }
    let task_name = if task_len == 0 {
        "?"
    } else {
        core::str::from_utf8(&task_buf[..task_len]).unwrap_or("?")
    };

    if from_el0 {
        kprintln!(
            "[arm64] USER FAULT (task={}, thread={}): ESR={:#018x}, FAR={:#018x}, ELR={:#018x}, LR={:#018x}, SP0={:#018x}, SPSR={:#018x}",
            task_name, thread_name, esr, far, elr, lr, sp_el0, spsr
        );
        if let Some(task) = crate::generic::proc::sys::curr_task() {
            task.notify_crash(elr as usize, far as usize, esr as usize);
        }
        crate::generic::proc::sys::terminate_current_task_and_yield();
    }

    kprintln!(
        "[arm64] KERNEL FAULT (task={}, thread={}): ESR={:#018x}, FAR={:#018x}, ELR={:#018x}, LR={:#018x}, SP0={:#018x}, SPSR={:#018x}",
        task_name, thread_name, esr, far, elr, lr, sp_el0, spsr
    );
    loop {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Halting CPU after unhandled kernel exception
        unsafe { asm!("wfe"); }
    }
}

#[no_mangle]
pub extern "C" fn arm64_try_demand_page(esr: u64, far: u64) -> usize {
    let ec = (esr >> 26) & 0x3F;
    let is_exec = ec == 0x20;
    let is_write = ec == 0x24 && ((esr >> 6) & 1) != 0;
    if crate::generic::mm::handle_user_page_fault(far as usize, is_write, is_exec).is_ok() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn arm64_exit_if_killed(spsr: u64) {
    if (spsr & 0xF) == 0 && crate::generic::proc::scheduler::curr_thread_or_task_dying() {
        <crate::hal::CurrentMmu as crate::hal::MmuHal>::switch_address_space(
            <crate::hal::CurrentMmu as crate::hal::MmuHal>::kernel_pgtable(),
            quark_abi::Asid(0),
        );
        crate::generic::proc::thread_exit();
    }
}

#[no_mangle]
pub extern "C" fn arm64_syscall_handler(
    id: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> usize {
    crate::generic::syscall::syscall_dispatch(id, a0, a1, a2, a3, a4, a5)
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text, "ax"
    .align 11
    .global arm64_vector_table
    arm64_vector_table:
        /* Current EL with SP0 */
        .align 7
        b .
        .align 7
        b .
        .align 7
        b .
        .align 7
        b .

        /* Current EL with SPx */
        .align 7
        b arm64_el1_sync        /* Synchronous */
        .align 7
        b arm64_el1_irq         /* IRQ */
        .align 7
        b arm64_el1_fiq         /* FIQ */
        .align 7
        b arm64_el1_serror      /* SError */

        /* Lower EL using AArch64 */
        .align 7
        b arm64_el0_sync        /* Synchronous (SVC / Abort) */
        .align 7
        b arm64_el0_irq         /* IRQ */
        .align 7
        b arm64_el0_fiq         /* FIQ */
        .align 7
        b arm64_el0_serror      /* SError */

        /* Lower EL (32-bit EL0 slots unused) */
        .align 7
        b .
        .align 7
        b .
        .align 7
        b .
        .align 7
        b .

    arm64_el1_fiq:
    arm64_el1_serror:
    arm64_el0_fiq:
    arm64_el0_serror:
        sub sp, sp, #272
        stp x10, x11, [sp, #80]
        mov x10, #2
        b arm64_sync_save_rest

    arm64_el1_sync:
        sub sp, sp, #272
        stp x10, x11, [sp, #80]
        mov x10, #1
        b arm64_sync_save_rest

    arm64_el0_sync:
        sub sp, sp, #272
        stp x10, x11, [sp, #80]
        mov x10, #0

    arm64_sync_save_rest:
        stp x0, x1, [sp, #0]
        stp x2, x3, [sp, #16]
        stp x4, x5, [sp, #32]
        stp x6, x7, [sp, #48]
        stp x8, x9, [sp, #64]
        stp x12, x13, [sp, #96]
        stp x14, x15, [sp, #112]
        stp x16, x17, [sp, #128]
        stp x18, x19, [sp, #144]
        stp x20, x21, [sp, #160]
        stp x22, x23, [sp, #176]
        stp x24, x25, [sp, #192]
        stp x26, x27, [sp, #208]
        stp x28, x29, [sp, #224]
        str x30, [sp, #240]

        mrs x9, elr_el1
        mrs x11, spsr_el1
        stp x9, x11, [sp, #256]

        /* Kernel EL1 synchronous traps never dispatch user SVCs. */
        cbnz x10, 1f

        mrs x9, esr_el1
        lsr x9, x9, #26
        cmp x9, #0x07 /* FP/SIMD access trapped by CPACR_EL1.FPEN=0b01 */
        b.eq arm64_el0_fp_trap
        cmp x9, #0x20 /* Instruction Abort from lower EL */
        b.eq arm64_el0_abort_check
        cmp x9, #0x24 /* Data Abort from lower EL */
        b.eq arm64_el0_abort_check
        cmp x9, #0x15 /* SVC from AArch64 EL0 */
        b.ne 1f

        mov x6, x5
        mov x5, x4
        mov x4, x3
        mov x3, x2
        mov x2, x1
        mov x1, x0
        mov x0, x8
        msr daifclr, #2
        bl arm64_syscall_handler
        str x0, [sp, #0]

    arm64_sync_return:
        msr daifset, #2
        ldr x0, [sp, #264]
        tst x0, #0xF
        b.ne 3f
        bl arm64_exit_if_killed
    3:
        ldp x9, x10, [sp, #256]
        msr elr_el1, x9
        msr spsr_el1, x10
        ldr x30, [sp, #240]
        ldp x28, x29, [sp, #224]
        ldp x26, x27, [sp, #208]
        ldp x24, x25, [sp, #192]
        ldp x22, x23, [sp, #176]
        ldp x20, x21, [sp, #160]
        ldp x18, x19, [sp, #144]
        ldp x16, x17, [sp, #128]
        ldp x14, x15, [sp, #112]
        ldp x12, x13, [sp, #96]
        ldp x10, x11, [sp, #80]
        ldp x8, x9, [sp, #64]
        ldp x6, x7, [sp, #48]
        ldp x4, x5, [sp, #32]
        ldp x2, x3, [sp, #16]
        ldp x0, x1, [sp, #0]
        add sp, sp, #272
        eret

    arm64_el0_fp_trap:
        /* Enable EL0+EL1 FP/SIMD (FPEN=0b11) and zero hardware registers on first use */
        .arch armv8-a+fp+simd
        mov x9, #(3 << 20)
        msr cpacr_el1, x9
        isb
        msr fpcr, xzr
        msr fpsr, xzr
        movi v0.16b, #0
        movi v1.16b, #0
        movi v2.16b, #0
        movi v3.16b, #0
        movi v4.16b, #0
        movi v5.16b, #0
        movi v6.16b, #0
        movi v7.16b, #0
        movi v8.16b, #0
        movi v9.16b, #0
        movi v10.16b, #0
        movi v11.16b, #0
        movi v12.16b, #0
        movi v13.16b, #0
        movi v14.16b, #0
        movi v15.16b, #0
        movi v16.16b, #0
        movi v17.16b, #0
        movi v18.16b, #0
        movi v19.16b, #0
        movi v20.16b, #0
        movi v21.16b, #0
        movi v22.16b, #0
        movi v23.16b, #0
        movi v24.16b, #0
        movi v25.16b, #0
        movi v26.16b, #0
        movi v27.16b, #0
        movi v28.16b, #0
        movi v29.16b, #0
        movi v30.16b, #0
        movi v31.16b, #0
        .arch armv8-a+nofp+nosimd
        b arm64_sync_return

    arm64_el0_abort_check:
        mrs x19, esr_el1
        mrs x20, far_el1
        mov x0, x19
        mov x1, x20
        msr daifclr, #2
        bl arm64_try_demand_page
        cbnz x0, arm64_sync_return
        msr daifset, #2
        mov x0, x19
        mov x1, x20
        b 2f

    1:
        mrs x0, esr_el1
        mrs x1, far_el1
    2:
        ldp x2, x5, [sp, #256]
        ldr x3, [sp, #240]
        mrs x4, sp_el0
        bl arm64_fault_handler

    arm64_el0_irq:
    arm64_el1_irq:
        sub sp, sp, #272
        stp x0, x1, [sp, #0]
        stp x2, x3, [sp, #16]
        stp x4, x5, [sp, #32]
        stp x6, x7, [sp, #48]
        stp x8, x9, [sp, #64]
        stp x10, x11, [sp, #80]
        stp x12, x13, [sp, #96]
        stp x14, x15, [sp, #112]
        stp x16, x17, [sp, #128]
        stp x18, x19, [sp, #144]
        stp x20, x21, [sp, #160]
        stp x22, x23, [sp, #176]
        stp x24, x25, [sp, #192]
        stp x26, x27, [sp, #208]
        stp x28, x29, [sp, #224]
        str x30, [sp, #240]

        mrs x9, elr_el1
        mrs x10, spsr_el1
        stp x9, x10, [sp, #256]

        bl arm64_irq_dispatch

        msr daifset, #2
        ldr x0, [sp, #264]
        tst x0, #0xF
        b.ne 4f
        bl arm64_exit_if_killed
    4:
        ldp x9, x10, [sp, #256]
        msr elr_el1, x9
        msr spsr_el1, x10
        ldr x30, [sp, #240]
        ldp x28, x29, [sp, #224]
        ldp x26, x27, [sp, #208]
        ldp x24, x25, [sp, #192]
        ldp x22, x23, [sp, #176]
        ldp x20, x21, [sp, #160]
        ldp x18, x19, [sp, #144]
        ldp x16, x17, [sp, #128]
        ldp x14, x15, [sp, #112]
        ldp x12, x13, [sp, #96]
        ldp x10, x11, [sp, #80]
        ldp x8, x9, [sp, #64]
        ldp x6, x7, [sp, #48]
        ldp x4, x5, [sp, #32]
        ldp x2, x3, [sp, #16]
        ldp x0, x1, [sp, #0]
        add sp, sp, #272
        eret
    "#
);
