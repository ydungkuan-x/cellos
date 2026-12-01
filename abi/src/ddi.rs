//! Device Driver Interface (DDI), Hardware Discovery, and Structured Request/Response ABI.

use crate::types::{CapHandle, PhysAddr, VirtAddr};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum IrqCmdType {
    CmdPioRead8 = 1,
    CmdPioRead16 = 2,
    CmdPioRead32 = 3,
    CmdPioWrite8 = 4,
    CmdPioWrite16 = 5,
    CmdPioWrite32 = 6,
    CmdPioWriteA8 = 7,
    CmdPioWriteA16 = 8,
    CmdPioWriteA32 = 9,
    CmdLoad = 10,
    CmdAnd = 11,
    CmdPredicate = 12,
    CmdAccept = 13,
    CmdDecline = 14,
}

/// Pseudocode command executed in kernel on hardware interrupt for user driver.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IrqCmd {
    pub cmd: u32,
    pub _pad0: u32,
    pub addr: PhysAddr,
    pub value: u32,
    pub _pad1: u32,
    pub srcarg: usize,
    pub dstarg: usize,
}

impl Default for IrqCmd {
    fn default() -> Self {
        Self {
            cmd: 0,
            _pad0: 0,
            addr: PhysAddr::ZERO,
            value: 0,
            _pad1: 0,
            srcarg: 0,
            dstarg: 0,
        }
    }
}

/// Container for user driver IRQ handling pseudocode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct IrqCode {
    pub rangecount: usize,
    pub cmdcount: usize,
}

/// MMIO physical-to-virtual mapping request for user-space drivers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MmioRange {
    pub paddr: PhysAddr,
    pub vaddr: VirtAddr,
    pub size: usize,
    pub flags: u32,
    pub _pad0: u32,
}

/// Hardware device category exposed by kernel `sysinfo` discovery.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum DeviceKind {
    #[default]
    Other = 0,
    Uart = 1,
    FwCfg = 2,
    VirtioInput = 3,
    VirtioGpu = 4,
    VirtioBlk = 5,
}

/// FDT/platform hardware resource descriptor returned by `SyscallId::SysinfoGetData`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SysinfoDevice {
    pub kind: DeviceKind,
    pub irq: u32,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub flags: u32,
    pub _pad0: u32,
    pub compatible: [u8; 48],
}

impl Default for SysinfoDevice {
    fn default() -> Self {
        Self {
            kind: DeviceKind::Other,
            irq: 0,
            mmio_base: 0,
            mmio_size: 0,
            flags: 0,
            _pad0: 0,
            compatible: [0; 48],
        }
    }
}

impl SysinfoDevice {
    pub fn compatible_str(&self) -> &str {
        let len = self.compatible.iter().position(|&b| b == 0).unwrap_or(self.compatible.len());
        core::str::from_utf8(&self.compatible[..len]).unwrap_or("")
    }
}

/// Structured request passed by user driver to `SyscallId::MmioMap`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PhysMapReq {
    pub phys_addr: u64,
    pub size: usize,
    pub flags: u32,
    pub cap_handle: CapHandle,
}

/// Structured request passed by user driver to `SyscallId::DmaAlloc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct DmaAllocReq {
    pub size: usize,
    pub align: usize,
    pub cap_handle: CapHandle,
    pub _pad0: u32,
}

/// Structured response written back by `SyscallId::DmaAlloc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct DmaAllocResp {
    pub virt_addr: usize,
    pub phys_addr: u64,
    pub size: usize,
}

/// Single physical scatter-gather segment returned by `SyscallId::DmaPin`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct DmaSgEntry {
    pub phys_addr: u64,
    pub len: usize,
}

/// Structured request passed by user driver to `SyscallId::DmaPin`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct DmaPinReq {
    pub vaddr: usize,
    pub size: usize,
    pub out_entries_ptr: usize,
    pub max_entries: usize,
    pub cap_handle: CapHandle,
    pub pin_cap: CapHandle,
}

/// Structured request passed by user driver to `SyscallId::IrqSubscribe`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct IrqRegisterReq {
    pub irq: u32,
    pub _pad0: u32,
    pub badge: usize,
    pub cap_handle: CapHandle,
    pub _pad1: u32,
}
