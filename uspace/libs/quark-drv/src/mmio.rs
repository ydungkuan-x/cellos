//! Safe Volatile MMIO Access with Explicit Hardware Memory Barriers.

use core::mem::size_of;
use core::ptr::{read_volatile, write_volatile};
use quark_abi::ddi::PhysMapReq;
use quark_abi::types::{CapHandle, PhysAddr, VirtAddr};
use quark_abi::{AreaFlags, Errno, PAGE_SIZE_4K};
use quark_rt::syscall::{sys_as_area_destroy, sys_mmio_map_req};
use crate::device::find_mmio_cap;

/// Full MMIO read/write memory barrier (`dsb sy` on ARM64, `fence iorw, iorw` on RISC-V).
#[inline(always)]
pub fn io_mb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Architectural data synchronization barrier across full system domain.
    unsafe { core::arch::asm!("dsb sy", options(nostack)); }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Architectural I/O & memory ordering fence.
    unsafe { core::arch::asm!("fence iorw, iorw", options(nostack)); }
}

/// Read memory barrier ordering prior MMIO reads before subsequent memory accesses.
#[inline(always)]
pub fn io_rmb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Architectural load synchronization barrier.
    unsafe { core::arch::asm!("dsb ld", options(nostack)); }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Architectural I/O read ordering fence.
    unsafe { core::arch::asm!("fence ir, ir", options(nostack)); }
}

/// Write memory barrier ordering prior writes before subsequent MMIO writes.
#[inline(always)]
pub fn io_wmb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Architectural store synchronization barrier.
    unsafe { core::arch::asm!("dsb st", options(nostack)); }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Architectural I/O write ordering fence.
    unsafe { core::arch::asm!("fence ow, ow", options(nostack)); }
}

/// Maps physical MMIO registers into user virtual address space using an explicit `CapHandle`.
pub fn map_mmio_range_with_cap(
    paddr: PhysAddr,
    vaddr: VirtAddr,
    pages: usize,
    cap_handle: CapHandle,
) -> Result<*mut u8, Errno> {
    let flags = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER;
    let req = PhysMapReq {
        phys_addr: paddr.0,
        size: pages.max(1) * PAGE_SIZE_4K,
        flags: flags.bits(),
        cap_handle,
    };
    let mapped_va = sys_mmio_map_req(&req, vaddr)?;
    Ok(mapped_va.0 as *mut u8)
}

/// Maps physical MMIO registers, automatically resolving the matching delegated MMIO `CapHandle`.
pub fn map_mmio_range(paddr: PhysAddr, vaddr: VirtAddr, pages: usize) -> Result<*mut u8, Errno> {
    let cap = find_mmio_cap(paddr, pages.max(1) * PAGE_SIZE_4K);
    map_mmio_range_with_cap(paddr, vaddr, pages, cap)
}

/// Bounds-checked volatile MMIO register region mapped into driver address space.
pub struct MmioRegion {
    base: usize,
    size: usize,
    owned: bool,
}

impl MmioRegion {
    pub fn map_with_cap(
        paddr: PhysAddr,
        vaddr: VirtAddr,
        size: usize,
        cap_handle: CapHandle,
    ) -> Result<Self, Errno> {
        let pages = ((size + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K).max(1);
        let ptr = map_mmio_range_with_cap(paddr, vaddr, pages, cap_handle)?;
        Ok(Self {
            base: ptr as usize,
            size: pages * PAGE_SIZE_4K,
            owned: true,
        })
    }

    pub fn map(paddr: PhysAddr, vaddr: VirtAddr, size: usize) -> Result<Self, Errno> {
        let pages = ((size + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K).max(1);
        let cap = find_mmio_cap(paddr, pages * PAGE_SIZE_4K);
        Self::map_with_cap(paddr, vaddr, size, cap)
    }

    #[inline]
    pub const unsafe fn from_raw(base: usize, size: usize) -> Self {
        Self { base, size, owned: false }
    }

    #[inline]
    pub const fn as_ptr(&self) -> *const u8 { self.base as *const u8 }
    #[inline]
    pub const fn as_mut_ptr(&self) -> *mut u8 { self.base as *mut u8 }
    #[inline]
    pub const fn len(&self) -> usize { self.size }

    #[inline]
    fn reg_ptr<T>(&self, offset: usize) -> Result<*mut T, Errno> {
        let end = offset.checked_add(size_of::<T>()).ok_or(Errno::EInval)?;
        if end > self.size || (offset % core::mem::align_of::<T>()) != 0 {
            return Err(Errno::EInval);
        }
        Ok((self.base + offset) as *mut T)
    }

    #[inline]
    pub fn try_read8(&self, offset: usize) -> Result<u8, Errno> {
        let p = self.reg_ptr::<u8>(offset)?;
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        let v = unsafe { read_volatile(p) };
        io_rmb();
        Ok(v)
    }

    #[inline]
    pub fn try_read16(&self, offset: usize) -> Result<u16, Errno> {
        let p = self.reg_ptr::<u16>(offset)?;
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        let v = unsafe { read_volatile(p) };
        io_rmb();
        Ok(v)
    }

    #[inline]
    pub fn try_read32(&self, offset: usize) -> Result<u32, Errno> {
        let p = self.reg_ptr::<u32>(offset)?;
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        let v = unsafe { read_volatile(p) };
        io_rmb();
        Ok(v)
    }

    #[inline]
    pub fn try_write8(&self, offset: usize, val: u8) -> Result<(), Errno> {
        let p = self.reg_ptr::<u8>(offset)?;
        io_wmb();
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        unsafe { write_volatile(p, val); }
        Ok(())
    }

    #[inline]
    pub fn try_write16(&self, offset: usize, val: u16) -> Result<(), Errno> {
        let p = self.reg_ptr::<u16>(offset)?;
        io_wmb();
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        unsafe { write_volatile(p, val); }
        Ok(())
    }

    #[inline]
    pub fn try_write32(&self, offset: usize, val: u32) -> Result<(), Errno> {
        let p = self.reg_ptr::<u32>(offset)?;
        io_wmb();
        // SAFETY: Bounds- and alignment-checked mapped MMIO register
        unsafe { write_volatile(p, val); }
        Ok(())
    }

    #[inline]
    pub fn read32(&self, offset: usize) -> u32 {
        self.try_read32(offset).expect("MMIO read32 out of bounds or unaligned")
    }

    #[inline]
    pub fn write32(&self, offset: usize, val: u32) {
        self.try_write32(offset, val).expect("MMIO write32 out of bounds or unaligned");
    }

    #[inline]
    pub fn read8(&self, offset: usize) -> u8 {
        self.try_read8(offset).expect("MMIO read8 out of bounds")
    }

    #[inline]
    pub fn write8(&self, offset: usize, val: u8) {
        self.try_write8(offset, val).expect("MMIO write8 out of bounds")
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        if self.owned {
            let _ = sys_as_area_destroy(VirtAddr(self.base));
        }
    }
}
