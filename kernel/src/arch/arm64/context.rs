//! ARM64 Thread Context and Context Switching.
//!

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct Arm64Context {
    pub sp: u64,
    pub pc: u64,
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64, // frame pointer
    pub sp_el0: u64,
    pub fpu_used: u64,
    pub tpidr_el0: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    pub vregs: [u128; 32],
}

impl Arm64Context {
    pub const fn empty() -> Self {
        Self {
            sp: 0,
            pc: 0,
            x19: 0,
            x20: 0,
            x21: 0,
            x22: 0,
            x23: 0,
            x24: 0,
            x25: 0,
            x26: 0,
            x27: 0,
            x28: 0,
            x29: 0,
            sp_el0: 0,
            fpu_used: 0,
            tpidr_el0: 0,
            fpcr: 0,
            fpsr: 0,
            vregs: [0; 32],
        }
    }

    pub fn init(&mut self, stack_top: usize, entry: usize) {
        self.sp = (stack_top & !15) as u64;
        self.pc = entry as u64;
        self.sp_el0 = 0;
        self.fpu_used = 0;
        self.tpidr_el0 = 0;
        self.fpcr = 0;
        self.fpsr = 0;
        self.vregs = [0; 32];
    }
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text, "ax"
    .global arm64_context_switch
    arm64_context_switch:
        /* x0 = &prev.context, x1 = &next.context */
        mov x2, sp
        stp x2, x30, [x0, #0]
        stp x19, x20, [x0, #16]
        stp x21, x22, [x0, #32]
        stp x23, x24, [x0, #48]
        stp x25, x26, [x0, #64]
        stp x27, x28, [x0, #80]
        str x29, [x0, #96]
        mrs x2, sp_el0
        str x2, [x0, #104]
        mrs x2, tpidr_el0
        str x2, [x0, #120]

        /* Lazy NEON/FP save/restore driven by CPACR_EL1.FPEN (0b11 enabled vs 0b01 EL0-trapped) */
        .arch armv8-a+fp+simd
        mrs x2, cpacr_el1
        tst x2, #(1 << 21)
        b.eq 1f

        mrs x2, fpcr
        mrs x3, fpsr
        stp x2, x3, [x0, #128]
        add x2, x0, #144
        stp q0,  q1,  [x2, #0]
        stp q2,  q3,  [x2, #32]
        stp q4,  q5,  [x2, #64]
        stp q6,  q7,  [x2, #96]
        stp q8,  q9,  [x2, #128]
        stp q10, q11, [x2, #160]
        stp q12, q13, [x2, #192]
        stp q14, q15, [x2, #224]
        stp q16, q17, [x2, #256]
        stp q18, q19, [x2, #288]
        stp q20, q21, [x2, #320]
        stp q22, q23, [x2, #352]
        stp q24, q25, [x2, #384]
        stp q26, q27, [x2, #416]
        stp q28, q29, [x2, #448]
        stp q30, q31, [x2, #480]
        mov x2, #1
        str x2, [x0, #112]

    1:
        ldr x2, [x1, #112]
        cbnz x2, 2f
        /* Next thread has not enabled EL0 FP/NEON yet: skip 512B restore and trap EL0 FP accesses */
        mov x3, #(1 << 20)
        msr cpacr_el1, x3
        isb
        b 3f

    2:
        mov x3, #(3 << 20)
        msr cpacr_el1, x3
        isb
        ldp x2, x3, [x1, #128]
        msr fpcr, x2
        msr fpsr, x3
        add x2, x1, #144
        ldp q0,  q1,  [x2, #0]
        ldp q2,  q3,  [x2, #32]
        ldp q4,  q5,  [x2, #64]
        ldp q6,  q7,  [x2, #96]
        ldp q8,  q9,  [x2, #128]
        ldp q10, q11, [x2, #160]
        ldp q12, q13, [x2, #192]
        ldp q14, q15, [x2, #224]
        ldp q16, q17, [x2, #256]
        ldp q18, q19, [x2, #288]
        ldp q20, q21, [x2, #320]
        ldp q22, q23, [x2, #352]
        ldp q24, q25, [x2, #384]
        ldp q26, q27, [x2, #416]
        ldp q28, q29, [x2, #448]
        ldp q30, q31, [x2, #480]

    3:
        .arch armv8-a+nofp+nosimd

        ldp x2, x30, [x1, #0]
        mov sp, x2
        ldp x19, x20, [x1, #16]
        ldp x21, x22, [x1, #32]
        ldp x23, x24, [x1, #48]
        ldp x25, x26, [x1, #64]
        ldp x27, x28, [x1, #80]
        ldr x29, [x1, #96]
        ldr x2, [x1, #104]
        msr sp_el0, x2
        ldr x2, [x1, #120]
        msr tpidr_el0, x2

        ret
    "#
);

extern "C" {
    pub fn arm64_context_switch(prev: *mut Arm64Context, next: *const Arm64Context);
}
