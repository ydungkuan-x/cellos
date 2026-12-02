//! QuarkOS Microkernel Main Entry (`#![no_std]`, `#![no_main]`).

#![no_std]
#![no_main]

extern crate alloc;

pub mod arch;
pub mod generic;
pub mod hal;

use core::panic::PanicInfo;
use crate::hal::{CpuHal, CurrentCpu};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n!!! KERNEL PANIC !!!");
    if let Some(loc) = info.location() {
        kprintln!("Location: {}:{}", loc.file(), loc.line());
    }
    kprintln!("Message: {}", info.message());
    CurrentCpu::halt();
}
