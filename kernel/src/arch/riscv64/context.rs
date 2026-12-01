//! RISC-V 64-bit Thread Context and Context Switching.
//!

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct Riscv64Context {
    pub sp: u64,
    pub pc: u64,
    pub gp: u64,
    pub tp: u64,
    pub s0: u64,
    pub s1: u64,
    pub s2: u64,
    pub s3: u64,
    pub s4: u64,
    pub s5: u64,
    pub s6: u64,
    pub s7: u64,
    pub s8: u64,
    pub s9: u64,
    pub s10: u64,
    pub s11: u64,
    pub fpu_valid: u64,
    pub fcsr: u64,
    pub fregs: [u64; 32],
}

impl Riscv64Context {
    pub const fn empty() -> Self {
        Self {
            sp: 0,
            pc: 0,
            gp: 0,
            tp: 0,
            s0: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            s5: 0,
            s6: 0,
            s7: 0,
            s8: 0,
            s9: 0,
            s10: 0,
            s11: 0,
            fpu_valid: 0,
            fcsr: 0,
            fregs: [0; 32],
        }
    }

    pub fn init(&mut self, stack_top: usize, entry: usize) {
        self.sp = (stack_top & !15) as u64;
        self.pc = entry as u64;
        self.fpu_valid = 0;
        self.fcsr = 0;
        self.fregs = [0; 32];
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Preserving active S-mode global pointer on initial thread context (`tp` stays core-local)
        unsafe {
            core::arch::asm!("mv {0}, gp", out(reg) self.gp, options(nomem, nostack));
        }
    }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text, "ax"
    .global riscv64_context_switch
    riscv64_context_switch:
        /* a0 = prev, a1 = next (`tp` is reserved as per-CPU pointer in SMP!) */
        sd sp, 0(a0)
        sd ra, 8(a0)
        sd gp, 16(a0)
        sd s0, 32(a0)
        sd s1, 40(a0)
        sd s2, 48(a0)
        sd s3, 56(a0)
        sd s4, 64(a0)
        sd s5, 72(a0)
        sd s6, 80(a0)
        sd s7, 88(a0)
        sd s8, 96(a0)
        sd s9, 104(a0)
        sd s10, 112(a0)
        sd s11, 120(a0)

        /* Lazy FPU save/restore driven by sstatus.FS (bits 14:13 == 0b11 Dirty) */
        .option push
        .option arch, +d
        csrr t0, sstatus
        li t2, 0x6000
        and t1, t0, t2
        bne t1, t2, 1f

        frcsr t3
        sd t3, 136(a0)
        fsd f0,  144(a0)
        fsd f1,  152(a0)
        fsd f2,  160(a0)
        fsd f3,  168(a0)
        fsd f4,  176(a0)
        fsd f5,  184(a0)
        fsd f6,  192(a0)
        fsd f7,  200(a0)
        fsd f8,  208(a0)
        fsd f9,  216(a0)
        fsd f10, 224(a0)
        fsd f11, 232(a0)
        fsd f12, 240(a0)
        fsd f13, 248(a0)
        fsd f14, 256(a0)
        fsd f15, 264(a0)
        fsd f16, 272(a0)
        fsd f17, 280(a0)
        fsd f18, 288(a0)
        fsd f19, 296(a0)
        fsd f20, 304(a0)
        fsd f21, 312(a0)
        fsd f22, 320(a0)
        fsd f23, 328(a0)
        fsd f24, 336(a0)
        fsd f25, 344(a0)
        fsd f26, 352(a0)
        fsd f27, 360(a0)
        fsd f28, 368(a0)
        fsd f29, 376(a0)
        fsd f30, 384(a0)
        fsd f31, 392(a0)
        li t3, 1
        sd t3, 128(a0)

    1:
        ld t4, 128(a1)
        bnez t4, 2f
        /* Skip zeroing FPU only if hardware FS is Off (0) or Initial (0x2000), preventing cross-task FPU leaks from Clean/Dirty state. */
        li t3, 0x4000
        bltu t1, t3, 3f

    2:
        csrc sstatus, t2
        li t3, 0x2000
        csrs sstatus, t3
        ld t3, 136(a1)
        fscsr t3
        fld f0,  144(a1)
        fld f1,  152(a1)
        fld f2,  160(a1)
        fld f3,  168(a1)
        fld f4,  176(a1)
        fld f5,  184(a1)
        fld f6,  192(a1)
        fld f7,  200(a1)
        fld f8,  208(a1)
        fld f9,  216(a1)
        fld f10, 224(a1)
        fld f11, 232(a1)
        fld f12, 240(a1)
        fld f13, 248(a1)
        fld f14, 256(a1)
        fld f15, 264(a1)
        fld f16, 272(a1)
        fld f17, 280(a1)
        fld f18, 288(a1)
        fld f19, 296(a1)
        fld f20, 304(a1)
        fld f21, 312(a1)
        fld f22, 320(a1)
        fld f23, 328(a1)
        fld f24, 336(a1)
        fld f25, 344(a1)
        fld f26, 352(a1)
        fld f27, 360(a1)
        fld f28, 368(a1)
        fld f29, 376(a1)
        fld f30, 384(a1)
        fld f31, 392(a1)
        csrc sstatus, t2
        beqz t4, 4f
        li t3, 0x4000
        csrs sstatus, t3
        j 3f
    4:
        li t3, 0x2000
        csrs sstatus, t3
    3:
        .option pop

        ld sp, 0(a1)
        ld ra, 8(a1)
        ld gp, 16(a1)
        ld s0, 32(a1)
        ld s1, 40(a1)
        ld s2, 48(a1)
        ld s3, 56(a1)
        ld s4, 64(a1)
        ld s5, 72(a1)
        ld s6, 80(a1)
        ld s7, 88(a1)
        ld s8, 96(a1)
        ld s9, 104(a1)
        ld s10, 112(a1)
        ld s11, 120(a1)

        ret
    "#
);

extern "C" {
    pub fn riscv64_context_switch(prev: *mut Riscv64Context, next: *const Riscv64Context);
}
