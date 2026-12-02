//! ARM64 User Mode (EL0) transition with per-task TTBR0_EL1 and SP_EL1 setup.

#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use quark_abi::{Asid, PhysAddr, VirtAddr};
use crate::arch::arm64::Arm64Mmu;
use crate::hal::MmuHal;

/// Switches to `root_pt` + `asid`, installs `kernel_sp` on `SP_EL1`, sets `SP_EL0`, and enters EL0.
pub fn enter_usermode(
    entry: VirtAddr,
    user_sp: VirtAddr,
    kernel_sp: usize,
    root_pt: PhysAddr,
    asid: Asid,
) -> ! {
    Arm64Mmu::switch_address_space(root_pt, asid);

    #[cfg(target_arch = "aarch64")]
    // SAFETY: Configuring SP_EL1, SPSR_EL1 (EL0t), ELR_EL1, SP_EL0 and returning via eret
    unsafe {
        let pc = entry.as_usize() as u64;
        let usp = user_sp.as_usize() as u64;
        let ksp = kernel_sp as u64;
        asm!(
            "msr daifset, #2",
            "mov x9, #(1 << 20)",
            "msr cpacr_el1, x9",
            "cbz x2, 1f",
            "mov sp, x2",
            "1:",
            "msr spsr_el1, xzr",
            "msr elr_el1, x0",
            "msr sp_el0, x1",
            "msr tpidr_el0, xzr",
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "mov x18, xzr",
            "mov x19, xzr",
            "mov x20, xzr",
            "mov x21, xzr",
            "mov x22, xzr",
            "mov x23, xzr",
            "mov x24, xzr",
            "mov x25, xzr",
            "mov x26, xzr",
            "mov x27, xzr",
            "mov x28, xzr",
            "mov x29, xzr",
            "mov x30, xzr",
            "isb",
            "eret",
            in("x0") pc,
            in("x1") usp,
            in("x2") ksp,
            options(noreturn)
        );
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (entry, user_sp, kernel_sp);
        loop {}
    }
}
