//! Contiguous Physical DMA Buffer Allocation via Structured ABI (`DmaAllocReq` / `DmaAllocResp`).

use quark_abi::ddi::{DmaAllocReq, DmaAllocResp};
use quark_abi::types::{CapHandle, PhysAddr, VirtAddr};
use quark_abi::{AreaFlags, Errno, PAGE_SIZE_2M, PAGE_SIZE_4K};
use quark_rt::syscall::{sys_dma_alloc_req_flags, sys_dma_free};
use crate::device::find_dma_cap;

/// Allocates contiguous physical DMA memory with optional `AreaFlags` (e.g. `WRITE_COMBINE`).
pub fn alloc_dma_req_flags(
    size: usize,
    align: usize,
    cap_handle: CapHandle,
    flags: AreaFlags,
) -> Result<DmaAllocResp, Errno> {
    let req = DmaAllocReq {
        size,
        align,
        cap_handle,
        _pad0: 0,
    };
    sys_dma_alloc_req_flags(&req, flags)
}

/// Allocates contiguous physical DMA memory using explicit `DmaAllocReq` / `DmaAllocResp`.
pub fn alloc_dma_req(size: usize, align: usize, cap_handle: CapHandle) -> Result<DmaAllocResp, Errno> {
    alloc_dma_req_flags(size, align, cap_handle, AreaFlags::empty())
}

/// Allocates `pages` contiguous 4KB DMA pages, resolving the caller's `CapType::Dma` handle automatically.
pub fn alloc_dma_buffer(pages: usize) -> Result<(*mut u8, PhysAddr), Errno> {
    let size = pages.max(1) * PAGE_SIZE_4K;
    let cap = find_dma_cap(size);
    let resp = alloc_dma_req(size, PAGE_SIZE_4K, cap)?;
    Ok((resp.virt_addr as *mut u8, PhysAddr(resp.phys_addr)))
}

/// Allocates a 2 MiB contiguous DMA block (`AreaFlags::HUGE_2M` + `PAGE_SIZE_2M` alignment).
pub fn alloc_dma_2mb() -> Result<DmaBuffer, Errno> {
    DmaBuffer::alloc_aligned(PAGE_SIZE_2M, PAGE_SIZE_2M)
}

/// Allocates a 2 MiB contiguous Write-Combining DMA block for high-bandwidth VRAM/GPU writes.
pub fn alloc_dma_2mb_wc() -> Result<DmaBuffer, Errno> {
    DmaBuffer::alloc_with_flags(PAGE_SIZE_2M, PAGE_SIZE_2M, AreaFlags::WRITE_COMBINE)
}

/// Owned contiguous DMA memory region unmapped automatically on drop.
pub struct DmaBuffer {
    vaddr: VirtAddr,
    paddr: PhysAddr,
    size: usize,
}

impl DmaBuffer {
    pub fn alloc(pages: usize) -> Result<Self, Errno> {
        let size = pages.max(1) * PAGE_SIZE_4K;
        Self::alloc_aligned(size, PAGE_SIZE_4K)
    }

    pub fn alloc_aligned(size: usize, align: usize) -> Result<Self, Errno> {
        Self::alloc_with_flags(size, align, AreaFlags::empty())
    }

    pub fn alloc_with_flags(size: usize, align: usize, flags: AreaFlags) -> Result<Self, Errno> {
        let cap = find_dma_cap(size);
        Self::alloc_with_cap_flags(size, align, cap, flags)
    }

    pub fn alloc_with_cap(size: usize, align: usize, cap_handle: CapHandle) -> Result<Self, Errno> {
        Self::alloc_with_cap_flags(size, align, cap_handle, AreaFlags::empty())
    }

    pub fn alloc_with_cap_flags(
        size: usize,
        align: usize,
        cap_handle: CapHandle,
        flags: AreaFlags,
    ) -> Result<Self, Errno> {
        let resp = alloc_dma_req_flags(size, align, cap_handle, flags)?;
        Ok(Self {
            vaddr: VirtAddr(resp.virt_addr),
            paddr: PhysAddr(resp.phys_addr),
            size: resp.size,
        })
    }

    #[inline]
    pub const fn vaddr(&self) -> VirtAddr { self.vaddr }
    #[inline]
    pub const fn paddr(&self) -> PhysAddr { self.paddr }
    #[inline]
    pub const fn size(&self) -> usize { self.size }
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 { self.vaddr.0 as *const u8 }
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 { self.vaddr.0 as *mut u8 }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: Contiguous mapped DMA allocation of `self.size` bytes
        unsafe { core::slice::from_raw_parts(self.as_ptr(), self.size) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: Contiguous mapped DMA allocation of `self.size` bytes
        unsafe { core::slice::from_raw_parts_mut(self.as_mut_ptr(), self.size) }
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        let _ = sys_dma_free(self.vaddr);
    }
}
