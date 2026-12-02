//! QuarkOS Unified Boot Information structures.
//!
//! Standard contract between Bootloader (`quark-boot`) and Microkernel (`quark-kernel`).

use crate::types::PhysAddr;

pub const BOOTINFO_MAGIC: u64 = 0x5155_4152_4B4F_5331; // "QUARKOS1"
pub const BOOTINFO_TASK_NAME_BUFLEN: usize = 32;
pub const TASKMAP_MAX_RECORDS: usize = 32;
pub const MEMMAP_MAX_RECORDS: usize = 128;
pub const CMDLINE_MAX_LEN: usize = 128;

/// Information about a user space boot task loaded from initrd.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct UTask {
    /// Physical address where the task binary was loaded.
    pub addr: PhysAddr,
    /// Size of the task binary in bytes.
    pub size: u64,
    /// Name of the task binary (null-padded ASCII).
    pub name: [u8; BOOTINFO_TASK_NAME_BUFLEN],
}

impl UTask {
    pub const fn new() -> Self {
        Self {
            addr: PhysAddr::ZERO,
            size: 0,
            name: [0; BOOTINFO_TASK_NAME_BUFLEN],
        }
    }
}

impl Default for UTask {
    fn default() -> Self {
        Self::new()
    }
}

/// Collection of user tasks loaded at boot time.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct TaskMap {
    /// Number of valid tasks loaded.
    pub cnt: usize,
    /// Array of tasks.
    pub tasks: [UTask; TASKMAP_MAX_RECORDS],
}

impl TaskMap {
    pub const fn new() -> Self {
        Self {
            cnt: 0,
            tasks: [UTask::new(); TASKMAP_MAX_RECORDS],
        }
    }
}

impl Default for TaskMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Classification of physical memory zones.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum MemType {
    #[default]
    Unusable = 0,
    Available = 1,
    AcpiReclaim = 2,
    Reserved = 3,
}

/// A contiguous physical memory zone.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MemZone {
    pub mem_type: MemType,
    pub start: PhysAddr,
    pub size: u64,
}

impl MemZone {
    pub const fn new() -> Self {
        Self {
            mem_type: MemType::Unusable,
            start: PhysAddr::ZERO,
            size: 0,
        }
    }
}

/// System physical memory map.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct MemMap {
    pub cnt: usize,
    pub total: u64,
    pub zones: [MemZone; MEMMAP_MAX_RECORDS],
}

impl MemMap {
    pub const fn new() -> Self {
        Self {
            cnt: 0,
            total: 0,
            zones: [MemZone::new(); MEMMAP_MAX_RECORDS],
        }
    }
}

impl Default for MemMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Early display / Framebuffer descriptor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct FramebufferInfo {
    pub paddr: PhysAddr,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u8,
}

impl FramebufferInfo {
    pub const fn new() -> Self {
        Self {
            paddr: PhysAddr::ZERO,
            width: 0,
            height: 0,
            pitch: 0,
            bpp: 0,
        }
    }
}

/// Standardized Boot Information structure passed to Kernel entry.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct BootInfo {
    pub magic: u64,
    pub taskmap: TaskMap,
    pub memmap: MemMap,
    pub dtb_ptr: u64,
    pub uefi_system_table: u64,
    pub framebuffer: FramebufferInfo,
    pub initrd_start: PhysAddr,
    pub initrd_size: u64,
    pub cmdline: [u8; CMDLINE_MAX_LEN],
}

impl BootInfo {
    pub const fn new() -> Self {
        Self {
            magic: BOOTINFO_MAGIC,
            taskmap: TaskMap::new(),
            memmap: MemMap::new(),
            dtb_ptr: 0,
            uefi_system_table: 0,
            framebuffer: FramebufferInfo::new(),
            initrd_start: PhysAddr::ZERO,
            initrd_size: 0,
            cmdline: [0; CMDLINE_MAX_LEN],
        }
    }
}

impl Default for BootInfo {
    fn default() -> Self {
        Self::new()
    }
}
