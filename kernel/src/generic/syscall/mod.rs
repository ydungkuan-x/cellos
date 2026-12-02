//! Syscall handling subsystem for QuarkOS.

pub mod copy;
pub mod dispatch;

pub use copy::{copy_from_user, copy_to_user, validate_user_buffer};
pub use dispatch::syscall_dispatch;
