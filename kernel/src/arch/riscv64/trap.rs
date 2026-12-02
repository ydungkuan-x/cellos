//! RISC-V 64-bit Interrupt (PLIC + OpenSBI Timer), Exception, and Trap-Stack Swap handling.

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use crate::hal::InterruptHal;
use crate::kprintln;

#[inline]
fn plic_base() -> usize {
    crate::hal::phys_to_virt(crate::generic::fdt::plic_paddr())
}

#[inline]
fn plic_senable() -> usize {
    plic_base() + 0x2080
}

#[cfg(target_arch = "riscv64")]
#[inline]
fn plic_sthreshold() -> *mut u32 {
    (plic_base() + 0x20_1000) as *mut u32
}

#[inline]
fn plic_sclaim() -> *mut u32 {
    (plic_base() + 0x20_1004) as *mut u32
}

pub struct Riscv64Interrupt;

impl InterruptHal for Riscv64Interrupt {
    fn init_controller() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Configuring sscratch=0 (S-mode), stvec, PLIC threshold, sie and SBI timer
        unsafe {
            extern "C" {
                static riscv64_trap_vector: u8;
            }
            asm!("csrw sscratch, zero", options(nomem, nostack));
            let trap_addr = &riscv64_trap_vector as *const u8 as usize;
            asm!("csrw stvec, {0}", in(reg) trap_addr, options(nomem, nostack));

            core::ptr::write_volatile(plic_sthreshold(), 0);

            // Enable Supervisor Software Interrupt (SSIE bit 1), Timer (STIE bit 5), External (SEIE bit 9)
            let sie_bits: usize = 0x222;
            asm!("csrs sie, {0}", in(reg) sie_bits, options(nomem, nostack));

            Self::schedule_timer_ns(2_000_000);
        }

        kprintln!(
            "[riscv64] Trap handler (sscratch-swap), PLIC ({:#x}) and OpenSBI Timer (timebase-frequency={} Hz) initialized.",
            crate::generic::fdt::plic_paddr(),
            crate::generic::fdt::riscv_timebase_hz()
        );
    }

    fn init_secondary_controller() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Initializing per-hart sscratch, stvec, SSIE|STIE bits in sie, and timer.
        unsafe {
            extern "C" {
                static riscv64_trap_vector: u8;
            }
            asm!("csrw sscratch, zero", options(nomem, nostack));
            let trap_addr = &riscv64_trap_vector as *const u8 as usize;
            asm!("csrw stvec, {0}", in(reg) trap_addr, options(nomem, nostack));

            let sie_bits: usize = 0x022; // SSIE (IPI) | STIE (Timer)
            asm!("csrs sie, {0}", in(reg) sie_bits, options(nomem, nostack));
            Self::schedule_timer_ns(2_000_000);
        }
    }

    fn schedule_timer_ns(delta_ns: u64) {
        let clamped = delta_ns.clamp(250_000, 2_000_000);
        let hz = crate::generic::fdt::riscv_timebase_hz().max(1);
        let ticks = ((clamped as u128 * hz as u128) / 1_000_000_000u128).max(1) as u64;
        sbi_set_timer(get_time().saturating_add(ticks));
    }

    fn enable_irq_line(irq: u32) {
        if irq > 0 && irq < 128 {
            let base = plic_base();
            let senable = plic_senable();
            // SAFETY: Setting non-zero priority and S-mode enable bit for PLIC source `irq`
            unsafe {
                let prio = (base + (irq as usize) * 4) as *mut u32;
                if core::ptr::read_volatile(prio) == 0 {
                    core::ptr::write_volatile(prio, 1);
                }
                let reg = (senable + ((irq as usize) / 32) * 4) as *mut u32;
                let mask = 1u32 << (irq % 32);
                core::ptr::write_volatile(reg, core::ptr::read_volatile(reg) | mask);
            }
        }
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Ensuring SEIE (bit 9) is enabled in sie
        unsafe {
            let seie_bit: usize = 0x200;
            asm!("csrs sie, {0}", in(reg) seie_bit, options(nomem, nostack));
        }
    }

    fn disable_irq_line(irq: u32) {
        if irq > 0 && irq < 128 {
            let senable = plic_senable();
            // SAFETY: Masking PLIC source `irq` in S-mode enable bitmap
            unsafe {
                let reg = (senable + ((irq as usize) / 32) * 4) as *mut u32;
                let mask = 1u32 << (irq % 32);
                core::ptr::write_volatile(reg, core::ptr::read_volatile(reg) & !mask);
            }
        }
    }
}

pub fn get_time() -> u64 {
    let t: u64;
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Reading time CSR
    unsafe {
        asm!("csrr {0}, time", out(reg) t, options(nomem, nostack));
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        t = 0;
    }
    t
}

pub fn sbi_set_timer(stime_value: u64) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Making OpenSBI legacy timer ecall (extension 0)
    unsafe {
        asm!(
            "mv a0, {0}",
            "li a7, 0",
            "ecall",
            in(reg) stime_value,
            out("a0") _,
            out("a7") _,
            options(nostack)
        );
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = stime_value;
}

#[no_mangle]
pub extern "C" fn riscv64_trap_dispatch(frame: *mut usize, scause: usize) {
    riscv64_trap_dispatch_inner(frame, scause);
    // SAFETY: Valid trap frame pushed on S-mode kernel stack.
    let sstatus = unsafe { *frame.add(17) };
    if (sstatus & 0x100) == 0 && crate::generic::proc::scheduler::curr_thread_or_task_dying() {
        <crate::hal::CurrentMmu as crate::hal::MmuHal>::switch_address_space(
            <crate::hal::CurrentMmu as crate::hal::MmuHal>::kernel_pgtable(),
            quark_abi::Asid(0),
        );
        crate::generic::proc::thread_exit();
    }
}

fn riscv64_trap_dispatch_inner(frame: *mut usize, scause: usize) {
    let is_interrupt = ((scause as u64) >> 63) != 0;
    let code = (scause as u64) & !(1u64 << 63);

    if is_interrupt {
        if code == 1 {
            #[cfg(target_arch = "riscv64")]
            // SAFETY: Clearing pending Supervisor Software Interrupt bit in sip.
            unsafe { asm!("csrc sip, 2", options(nomem, nostack)); }
            crate::generic::proc::on_ipi_reschedule();
        } else if code == 5 {
            Riscv64Interrupt::schedule_timer_ns(crate::generic::proc::next_timer_delta_ns());
            crate::generic::proc::on_timer_interrupt();
        } else if code == 9 {
            let _irq_ctx = crate::generic::synch::enter_irq_context();
            // SAFETY: Claiming, masking, forwarding, and completing PLIC external interrupt
            unsafe {
                let sclaim = plic_sclaim();
                let irq = core::ptr::read_volatile(sclaim);
                if irq != 0 {
                    Riscv64Interrupt::disable_irq_line(irq);
                    crate::generic::ddi::dispatch_hardware_irq(irq);
                    core::ptr::write_volatile(sclaim, irq);
                }
            }
        }
        crate::generic::proc::sync_asid_generation_if_needed();
    } else if code == 8 {
        // SAFETY: Valid trap frame pushed on S-mode kernel stack
        unsafe {
            let a0 = *frame.add(4);
            let a1 = *frame.add(5);
            let a2 = *frame.add(6);
            let a3 = *frame.add(7);
            let a4 = *frame.add(8);
            let a5 = *frame.add(9);
            let a7 = *frame.add(11);

            #[cfg(target_arch = "riscv64")]
            asm!("csrsi sstatus, 0x2", options(nomem, nostack));
            let ret = crate::generic::syscall::syscall_dispatch(a7, a0, a1, a2, a3, a4, a5);
            #[cfg(target_arch = "riscv64")]
            asm!("csrci sstatus, 0x2", options(nomem, nostack));
            *frame.add(4) = ret;
            *frame.add(16) += 4; // Advance sepc past 4-byte ecall
        }
    } else {
        let sepc = unsafe { *frame.add(16) };
        let sstatus = unsafe { *frame.add(17) };
        let from_umode = (sstatus & 0x100) == 0;
        #[cfg(target_arch = "riscv64")]
        let stval: usize = {
            let v: usize;
            // SAFETY: Reading stval CSR for diagnostics
            unsafe { asm!("csrr {0}, stval", out(reg) v, options(nomem, nostack)); }
            v
        };
        #[cfg(not(target_arch = "riscv64"))]
        let stval: usize = 0;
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

        if from_umode {
            if code == 12 || code == 13 || code == 15 {
                #[cfg(target_arch = "riscv64")]
                // SAFETY: `stval` is already latched and `sscratch == 0` for safe nested S-mode IRQs.
                unsafe { asm!("csrsi sstatus, 0x2", options(nomem, nostack)); }
                let ok = crate::generic::mm::handle_user_page_fault(
                    stval,
                    code == 15,
                    code == 12,
                )
                .is_ok();
                #[cfg(target_arch = "riscv64")]
                // SAFETY: Re-mask S-mode IRQs before returning or entering fatal fault handler.
                unsafe { asm!("csrci sstatus, 0x2", options(nomem, nostack)); }
                if ok {
                    return;
                }
            }
            kprintln!(
                "[riscv64] USER FAULT (task={}, thread={}): scause={:#x}, sepc={:#x}, stval={:#x}",
                task_name, thread_name, scause, sepc, stval
            );
            if let Some(task) = crate::generic::proc::sys::curr_task() {
                task.notify_crash(sepc, stval, scause);
            }
            crate::generic::proc::sys::terminate_current_task_and_yield();
        }

        kprintln!(
            "[riscv64] KERNEL TRAP (task={}, thread={}): scause={:#x}, sepc={:#x}, stval={:#x}",
            task_name, thread_name, scause, sepc, stval
        );
        loop {
            #[cfg(target_arch = "riscv64")]
            unsafe { asm!("wfi"); }
        }
    }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text, "ax"
    .align 4
    .global riscv64_trap_vector
    riscv64_trap_vector:
        /* Swap sp with sscratch: U-mode trap sets sp=kernel_sp, sscratch=user_sp;
           S-mode trap (sscratch==0) produces sp==0, sscratch=orig_kernel_sp. */
        csrrw sp, sscratch, sp
        bnez sp, 1f
        csrr sp, sscratch
        csrw sscratch, zero
    1:
        addi sp, sp, -288
        sd ra, 0(sp)
        sd t0, 8(sp)
        sd t1, 16(sp)
        sd t2, 24(sp)
        sd a0, 32(sp)
        sd a1, 40(sp)
        sd a2, 48(sp)
        sd a3, 56(sp)
        sd a4, 64(sp)
        sd a5, 72(sp)
        sd a6, 80(sp)
        sd a7, 88(sp)
        sd t3, 96(sp)
        sd t4, 104(sp)
        sd t5, 112(sp)
        sd t6, 120(sp)

        csrr t0, sepc
        sd t0, 128(sp)
        csrr t1, sstatus
        sd t1, 136(sp)
        csrr t2, sscratch
        sd t2, 144(sp)
        sd tp, 152(sp)
        sd gp, 160(sp)
        csrw sscratch, zero
        andi t3, t1, 0x100
        bnez t3, 3f
        ld tp, 288(sp)
        la gp, RISCV64_KERNEL_GP
        ld gp, 0(gp)
    3:

        mv a0, sp
        csrr a1, scause
        call riscv64_trap_dispatch

        csrci sstatus, 0x2
        ld t0, 128(sp)
        csrw sepc, t0
        ld t1, 136(sp)
        /* Preserve post-context-switch sstatus.FS (bits 14:13, 0x6000) instead of restoring stale FS. */
        li t2, 0x6000
        csrr t3, sstatus
        and t3, t3, t2
        not t2, t2
        and t1, t1, t2
        or t1, t1, t3
        csrw sstatus, t1
        andi t1, t1, 0x100
        bnez t1, 2f

        /* Returning to U-mode: update kernel_sp[0] with active core PerCpu tp, then restore user tp, gp & sp */
        addi t0, sp, 288
        sd tp, 0(t0)
        csrw sscratch, t0
        ld tp, 152(sp)
        ld gp, 160(sp)
        ld ra, 0(sp)
        ld t0, 8(sp)
        ld t1, 16(sp)
        ld t2, 24(sp)
        ld a0, 32(sp)
        ld a1, 40(sp)
        ld a2, 48(sp)
        ld a3, 56(sp)
        ld a4, 64(sp)
        ld a5, 72(sp)
        ld a6, 80(sp)
        ld a7, 88(sp)
        ld t3, 96(sp)
        ld t4, 104(sp)
        ld t5, 112(sp)
        ld t6, 120(sp)
        ld sp, 144(sp)
        sret

    2:
        /* Returning to S-mode: leave sscratch=0 and unwind frame */
        ld gp, 160(sp)
        ld ra, 0(sp)
        ld t0, 8(sp)
        ld t1, 16(sp)
        ld t2, 24(sp)
        ld a0, 32(sp)
        ld a1, 40(sp)
        ld a2, 48(sp)
        ld a3, 56(sp)
        ld a4, 64(sp)
        ld a5, 72(sp)
        ld a6, 80(sp)
        ld a7, 88(sp)
        ld t3, 96(sp)
        ld t4, 104(sp)
        ld t5, 112(sp)
        ld t6, 120(sp)
        addi sp, sp, 288
        sret
    "#
);
