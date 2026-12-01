//! ARM64 (AArch64) ABI, ELF and Syscall register conventions.

pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SHIFT: usize = 12;

pub const ELF_MACHINE: u16 = 183; // EM_AARCH64
pub const ELF_DATA_ENCODING: u8 = 1; // ELFDATA2LSB
pub const ELF_CLASS: u8 = 2; // ELFCLASS64
pub const R_AARCH64_RELATIVE: u32 = 1027;

pub const BOOT_OFFSET: u64 = 0x4008_0000;

pub const TRAP_INSTRUCTION: &'static str = "svc #0";
pub const SYSCALL_REG_NUM: &'static str = "x0";
pub const SYSCALL_REG_ARGS: [&'static str; 5] = ["x1", "x2", "x3", "x4", "x5"];
pub const SYSCALL_REG_RET: &'static str = "x0";
