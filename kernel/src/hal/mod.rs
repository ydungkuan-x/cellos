//! Hardware Abstraction Layer (HAL) for QuarkOS Microkernel.

use quark_abi::mm::AreaFlags;
use quark_abi::{Asid, Errno, MemMap, PhysAddr, VirtAddr};

#[cfg(target_arch = "aarch64")]
pub const KERNEL_VIRT_OFFSET: u64 = 0xFFFF_0000_0000_0000;
#[cfg(target_arch = "riscv64")]
pub const KERNEL_VIRT_OFFSET: u64 = 0xFFFF_FFC0_0000_0000;

#[cfg(target_arch = "aarch64")]
pub const KSTACK_REGION_BASE: usize = 0xFFFF_0080_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
pub const KSTACK_REGION_BASE: usize = 0xFFFF_FFFF_8000_0000;

#[inline]
pub const fn phys_to_virt(paddr: u64) -> usize {
    (paddr + KERNEL_VIRT_OFFSET) as usize
}

#[inline]
pub const fn virt_to_phys(vaddr: usize) -> u64 {
    (vaddr as u64).wrapping_sub(KERNEL_VIRT_OFFSET)
}

/// Supported hardware MMU mapping granules across ARM64 (4K/2M/1G) and RISC-V Sv39 (4K/2M/1G).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}

impl PageSize {
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Size4K => 4096,
            Self::Size2M => 2 * 1024 * 1024,
            Self::Size1G => 1024 * 1024 * 1024,
        }
    }

    #[inline]
    pub const fn align_mask(self) -> usize {
        self.bytes() - 1
    }
}

/// Early console output interface.
pub trait ConsoleHal {
    fn early_putc(c: u8);
    fn early_puts(s: &str) {
        for b in s.bytes() {
            Self::early_putc(b);
        }
    }
}

/// CPU state management, per-CPU anchors, and SMP control interface.
pub trait CpuHal {
    const ARCH_NAME: &'static str;
    fn cpu_id() -> usize;
    fn percpu_ptr() -> usize;
    fn set_percpu_ptr(ptr: usize);
    fn monotonic_ns() -> u64;
    /// Reads 64 bits of hardware entropy when supported (e.g., ARMv8.5 `FEAT_RNG` `RNDR`).
    fn hw_random_u64() -> Option<u64> {
        None
    }
    fn start_secondary_cpu(cpu_idx: usize, hw_id: usize) -> bool;
    fn send_resched_ipi(target_hw_id: usize);
    fn halt() -> !;
    fn reboot() -> !;
    fn wait_for_interrupt();
    fn enable_irq();
    fn disable_irq();
    fn is_irq_enabled() -> bool;
}

/// Memory Management Unit (MMU) interface with 4KB/2MB/1GB mappings and per-task AddressSpace isolation.
pub trait MmuHal {
    fn init_paging(memmap: &MemMap);
    fn kernel_pgtable() -> PhysAddr;
    fn create_user_pgtable() -> Option<PhysAddr>;
    fn free_user_pgtable(root_pt: PhysAddr);
    fn map_user_page(root_pt: PhysAddr, vaddr: VirtAddr, paddr: PhysAddr, flags: AreaFlags) -> Result<(), Errno>;
    fn map_user_page_sized(
        root_pt: PhysAddr,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        size: PageSize,
        flags: AreaFlags,
    ) -> Result<(), Errno>;
    fn unmap_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Result<(), Errno>;
    fn prune_empty_tables(root_pt: PhysAddr, asid: Asid, vaddr: VirtAddr);
    fn map_kernel_stack_page(vaddr: VirtAddr, paddr: PhysAddr) -> Result<(), Errno>;
    fn unmap_kernel_stack_page(vaddr: VirtAddr);
    fn translate_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Option<PhysAddr>;
    fn switch_address_space(root_pt: PhysAddr, asid: Asid);
    fn map_page(vaddr: VirtAddr, paddr: PhysAddr, flags: usize) -> Result<(), Errno>;
    fn unmap_page(vaddr: VirtAddr) -> Result<(), Errno>;
    fn flush_tlb();
    fn flush_tlb_asid(asid: Asid);
    fn flush_tlb_page(asid: Asid, vaddr: VirtAddr);
    fn flush_icache_range(paddr: PhysAddr, len: usize);
    fn clean_dcache_range(paddr: PhysAddr, len: usize);
}

/// Interrupt Controller interface (GIC / PLIC).
pub trait InterruptHal {
    fn init_controller();
    fn init_secondary_controller();
    fn enable_irq_line(irq: u32);
    fn disable_irq_line(irq: u32);
    fn schedule_timer_ns(delta_ns: u64);
}

/// Context switching interface.
pub trait ContextHal {
    unsafe fn switch(prev: *mut ArchContext, next: *const ArchContext);
}

/// Device-isolated I/O Virtual Address (`Iova`) returned by `IommuHal`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Iova(pub usize);

/// Identifier of a hardware or passthrough DMA isolation domain (`IommuHal`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct IommuDomainId(pub u32);

/// Hardware-agnostic DMA translation and isolation interface (ARM SMMUv3 / RISC-V IOMMU / Passthrough).
pub trait IommuHal {
    fn is_hardware_enforced() -> bool;
    fn create_domain(device_id: u32) -> Result<IommuDomainId, Errno>;
    fn destroy_domain(domain: IommuDomainId);
    fn map_pages(domain: IommuDomainId, phys: PhysAddr, pages: usize, writable: bool) -> Result<Iova, Errno>;
    fn unmap_pages(domain: IommuDomainId, iova: Iova, pages: usize);
    fn attach_stream(_domain: IommuDomainId, _stream_id: u32) -> Result<(), Errno> {
        Ok(())
    }
    fn detach_stream(_stream_id: u32) {}
}

pub type CurrentIommu = crate::generic::ddi::iommu::RuntimeIommu;

#[cfg(target_arch = "aarch64")]
pub use crate::arch::arm64::{
    Arm64Console as CurrentConsole, Arm64Context as ArchContext, Arm64Cpu as CurrentCpu,
    Arm64Interrupt as CurrentInterrupt, Arm64Mmu as CurrentMmu, Arm64PanGuard as PanGuard,
};
#[cfg(target_arch = "aarch64")]
pub struct CurrentContext;
#[cfg(target_arch = "aarch64")]
impl ContextHal for CurrentContext {
    unsafe fn switch(prev: *mut ArchContext, next: *const ArchContext) {
        crate::arch::arm64::arm64_context_switch(prev, next);
    }
}

#[cfg(target_arch = "riscv64")]
pub use crate::arch::riscv64::{
    Riscv64Console as CurrentConsole, Riscv64Context as ArchContext, Riscv64Cpu as CurrentCpu,
    Riscv64Interrupt as CurrentInterrupt, Riscv64Mmu as CurrentMmu,
};
#[cfg(target_arch = "riscv64")]
pub struct PanGuard;
#[cfg(target_arch = "riscv64")]
impl PanGuard {
    #[inline]
    pub fn new() -> Self {
        Self
    }
}
#[cfg(target_arch = "riscv64")]
pub struct CurrentContext;
#[cfg(target_arch = "riscv64")]
impl ContextHal for CurrentContext {
    unsafe fn switch(prev: *mut ArchContext, next: *const ArchContext) {
        crate::arch::riscv64::riscv64_context_switch(prev, next);
    }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
pub use crate::arch::arm64::{
    Arm64Console as CurrentConsole, Arm64Context as ArchContext, Arm64Cpu as CurrentCpu,
    Arm64Interrupt as CurrentInterrupt, Arm64Mmu as CurrentMmu,
};
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
pub struct PanGuard;
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
impl PanGuard {
    #[inline]
    pub fn new() -> Self {
        Self
    }
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
pub struct CurrentContext;
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
impl ContextHal for CurrentContext {
    unsafe fn switch(_prev: *mut ArchContext, _next: *const ArchContext) {}
}
