//! Virtual Memory Object (VMO) backing storage for `AsArea` and shared memory.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use quark_abi::{PhysAddr, TaskId};
use crate::generic::mm::FRAME_ALLOCATOR;

/// Shared backing physical frame storage for an address space area (eager or `LATE_RESERVE`).
#[derive(Debug)]
pub struct VmoObject {
    pub size: usize,
    pub is_mmio: bool,
    pub is_huge_2m: bool,
    pub is_lazy: bool,
    pub frames: Vec<PhysAddr>,
    pub lazy_frames: BTreeMap<usize, PhysAddr>,
    pub dma_charge: Option<(TaskId, usize)>,
}

impl VmoObject {
    pub fn new_lazy(size: usize) -> Self {
        Self {
            size,
            is_mmio: false,
            is_huge_2m: false,
            is_lazy: true,
            frames: Vec::new(),
            lazy_frames: BTreeMap::new(),
            dma_charge: None,
        }
    }

    pub fn new_backed(size: usize, is_mmio: bool, is_huge_2m: bool, frames: Vec<PhysAddr>) -> Self {
        Self {
            size,
            is_mmio,
            is_huge_2m,
            is_lazy: false,
            frames,
            lazy_frames: BTreeMap::new(),
            dma_charge: None,
        }
    }

    pub fn first_paddr(&self) -> PhysAddr {
        self.frames
            .first()
            .copied()
            .or_else(|| self.lazy_frames.values().next().copied())
            .unwrap_or(PhysAddr::ZERO)
    }
}

impl Drop for VmoObject {
    fn drop(&mut self) {
        if let Some((tid, bytes)) = self.dma_charge.take() {
            if let Some(owner) = crate::generic::proc::task::get_task(tid) {
                owner.uncharge_dma(bytes);
            }
        }
        if self.is_mmio {
            return;
        }
        if self.frames.is_empty() && self.lazy_frames.is_empty() {
            return;
        }
        let mut fa = FRAME_ALLOCATOR.lock();
        for &pa in &self.frames {
            fa.release_frame(pa);
        }
        for &pa in self.lazy_frames.values() {
            fa.release_frame(pa);
        }
    }
}
