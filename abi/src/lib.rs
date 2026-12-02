//! QuarkOS ABI (Application Binary Interface) definitions in Rust.
//!
//! Provides `#[repr(C)]` data structures, constants, syscall numbers,
//! IPC protocol structures, unified BootInfo, and error codes
//! shared between Kernel and Userspace across ARM64 and RISCV64.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod arch;
pub mod boot;
pub mod cap;
pub mod ddi;
pub mod errno;
pub mod ipc;
pub mod mm;
pub mod syscall;
pub mod types;

/// QuarkOS Kernel-Userspace ABI version (`major << 16 | minor`, `0x0001_0000` = v1.0).
pub const QUARK_ABI_VERSION: u32 = 0x0001_0000;

// Re-exports
pub use boot::{BootInfo, FramebufferInfo, MemMap, MemType, MemZone, TaskMap, UTask, BOOTINFO_MAGIC};
pub use cap::{CapDesc, CapRights, CapTransfer, CapType, TaskSpawnReq, CAP_NIL, PHONE_NS};
pub use ddi::{
    DeviceKind, DmaAllocReq, DmaAllocResp, IrqCmd, IrqCmdType, IrqCode, IrqRegisterReq, MmioRange,
    PhysMapReq, SysinfoDevice,
};
pub use errno::Errno;
pub use ipc::{IpcAnswer, IpcCall, IpcData, IPC_CALL_LEN, IPC_MAX_ASYNC_CALLS};
pub use mm::{AreaFlags, AsAreaInfo, PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K};
pub use syscall::{SyscallArgs, SyscallId, SYS_THREAD_SET_PROFILE};
pub use types::{Asid, CapHandle, PhysAddr, TaskId, ThreadId, VirtAddr};
