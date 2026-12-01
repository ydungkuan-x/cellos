//! Generic microkernel subsystems.

pub mod cap;
pub mod ddi;
pub mod elf;
pub mod fdt;
pub mod initrd;
pub mod ipc;
pub mod klog;
pub mod main;
pub mod mm;
pub mod proc;
#[cfg(feature = "selftest")]
pub mod selftest;
pub mod synch;
pub mod syscall;
pub mod sysinfo;
