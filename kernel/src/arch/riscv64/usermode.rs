//! RISC-V 64-bit User Mode (U-mode) transition with satp + sscratch kernel stack setup.

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use quark_abi::{Asid, PhysAddr, VirtAddr};
use crate::arch::riscv64::Riscv64Mmu;
use crate::hal::MmuHal;

/// Switches `satp` to `(asid, root_pt)`, enables `sstatus.FS`, installs `kernel_sp` in `sscratch`, and returns into U-mode.
pub fn enter_usermode(
    entry: VirtAddr,
    user_sp: VirtAddr,
    kernel_sp: usize,
    root_pt: PhysAddr,
    asid: Asid,
) -> ! {
    Riscv64Mmu::switch_address_space(root_pt, asid);

    #[cfg(target_arch = "riscv64")]
    // SAFETY: Configuring sstatus (SPP=0, SPIE=1, FS=Initial), zeroing user FPU state, sscratch, sepc, and sp
    unsafe {
        let pc = entry.as_usize() as u64;
        let usp = user_sp.as_usize() as u64;
        let ksp = kernel_sp as u64;
        asm!(
            ".option push",
            ".option arch, +d",
            "csrci sstatus, 0x2",
            "li t0, 0x6000",
            "csrc sstatus, t0",
            "li t0, 0x2000",
            "csrs sstatus, t0",
            "fscsr zero",
            "fmv.d.x f0, zero",
            "fmv.d.x f1, zero",
            "fmv.d.x f2, zero",
            "fmv.d.x f3, zero",
            "fmv.d.x f4, zero",
            "fmv.d.x f5, zero",
            "fmv.d.x f6, zero",
            "fmv.d.x f7, zero",
            "fmv.d.x f8, zero",
            "fmv.d.x f9, zero",
            "fmv.d.x f10, zero",
            "fmv.d.x f11, zero",
            "fmv.d.x f12, zero",
            "fmv.d.x f13, zero",
            "fmv.d.x f14, zero",
            "fmv.d.x f15, zero",
            "fmv.d.x f16, zero",
            "fmv.d.x f17, zero",
            "fmv.d.x f18, zero",
            "fmv.d.x f19, zero",
            "fmv.d.x f20, zero",
            "fmv.d.x f21, zero",
            "fmv.d.x f22, zero",
            "fmv.d.x f23, zero",
            "fmv.d.x f24, zero",
            "fmv.d.x f25, zero",
            "fmv.d.x f26, zero",
            "fmv.d.x f27, zero",
            "fmv.d.x f28, zero",
            "fmv.d.x f29, zero",
            "fmv.d.x f30, zero",
            "fmv.d.x f31, zero",
            "li t0, 0x6000",
            "csrc sstatus, t0",
            "li t0, 0x2000",
            "csrs sstatus, t0",
            ".option pop",
            "mv t0, a2",
            "bnez t0, 1f",
            "mv t0, sp",
            "1:",
            "sd tp, 0(t0)",
            "csrw sscratch, t0",
            "li t0, 0x100",
            "csrc sstatus, t0",
            "li t0, 0x20",
            "csrs sstatus, t0",
            "csrw sepc, a0",
            "mv sp, a1",
            "mv ra, zero",
            "mv gp, zero",
            "mv tp, zero",
            "mv t0, zero",
            "mv t1, zero",
            "mv t2, zero",
            "mv t3, zero",
            "mv t4, zero",
            "mv t5, zero",
            "mv t6, zero",
            "mv s0, zero",
            "mv s1, zero",
            "mv s2, zero",
            "mv s3, zero",
            "mv s4, zero",
            "mv s5, zero",
            "mv s6, zero",
            "mv s7, zero",
            "mv s8, zero",
            "mv s9, zero",
            "mv s10, zero",
            "mv s11, zero",
            "mv a0, zero",
            "mv a1, zero",
            "mv a2, zero",
            "mv a3, zero",
            "mv a4, zero",
            "mv a5, zero",
            "mv a6, zero",
            "mv a7, zero",
            "sret",
            in("a0") pc,
            in("a1") usp,
            in("a2") ksp,
            options(noreturn)
        );
    }

    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = (entry, user_sp, kernel_sp);
        loop {}
    }
}
