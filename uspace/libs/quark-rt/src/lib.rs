//! QuarkOS Userspace Runtime (`quark-rt`).
//!
//! Provides the entry point (_start), raw syscall assembly wrappers for 3 architectures,
//! user heap allocator, console I/O macros, and standard panic handling.

#![no_std]

extern crate alloc;

pub mod allocator;
pub mod entry;
pub mod io;
pub mod panic;
pub mod sync;
pub mod syscall;

pub use allocator::init_user_heap;
pub use io::{_uprint, print_str};
pub use sync::{FutexCondvar, FutexFence, FutexLock};
pub use syscall::*;
