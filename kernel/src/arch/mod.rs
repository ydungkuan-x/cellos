//! Architecture modules and HAL re-exports.

pub mod arm64;
pub mod riscv64;

#[cfg(target_arch = "aarch64")]
pub use arm64::*;

#[cfg(target_arch = "riscv64")]
pub use riscv64::*;

#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
pub use arm64::*;
