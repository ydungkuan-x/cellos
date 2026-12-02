//! User-space panic handler.

use core::panic::PanicInfo;
use crate::syscall::sys_thread_exit;
use crate::uprintln;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("\n[USER PANIC] {}", info);
    sys_thread_exit(101);
}
