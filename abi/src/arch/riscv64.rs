//! RISC-V 64-bit ABI, ELF and Syscall register conventions.

pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SHIFT: usize = 12;

pub const ELF_MACHINE: u16 = 243; // EM_RISCV
pub const ELF_DATA_ENCODING: u8 = 1; // ELFDATA2LSB
pub const ELF_CLASS: u8 = 2; // ELFCLASS64

pub const BOOT_OFFSET: u64 = 0x8020_0000;

pub const TRAP_INSTRUCTION: &'static str = "ecall";
pub const SYSCALL_REG_NUM: &'static str = "a7";
pub const SYSCALL_REG_ARGS: [&'static str; 6] = ["a0", "a1", "a2", "a3", "a4", "a5"];
pub const SYSCALL_REG_RET: &'static str = "a0";
