//! Guard-Page Protected Kernel Stack Arena Allocator (`1 Guard 4KB + 8 Stack 32KB = 36KB/slot`).
//!
//! Uses a static lock-free-compatible bitmap inside `KSTACK_ALLOC` (zero heap allocations).

use quark_abi::{Errno, PhysAddr, VirtAddr};
use crate::generic::mm::{FRAME_ALLOCATOR, PAGE_SIZE};
use crate::generic::synch::IrqSpinLock;
use crate::hal::{CurrentMmu, MmuHal, KSTACK_REGION_BASE};

pub const KERNEL_STACK_PAGES: usize = 8;
pub const KERNEL_STACK_SIZE: usize = KERNEL_STACK_PAGES * PAGE_SIZE;
pub const KSTACK_SLOT_PAGES: usize = 1 + KERNEL_STACK_PAGES;
pub const KSTACK_SLOT_BYTES: usize = KSTACK_SLOT_PAGES * PAGE_SIZE;
pub const MAX_KSTACK_SLOTS: usize = 4096;
const BITMAP_WORDS: usize = MAX_KSTACK_SLOTS / 64;

struct KstackAllocator {
    used: [u64; BITMAP_WORDS],
}

impl KstackAllocator {
    const fn new() -> Self {
        Self {
            used: [0u64; BITMAP_WORDS],
        }
    }

    fn alloc_slot(&mut self) -> Result<usize, Errno> {
        for (word_idx, word) in self.used.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if slot < MAX_KSTACK_SLOTS {
                    *word |= 1u64 << bit;
                    return Ok(slot);
                }
            }
        }
        Err(Errno::ENoMem)
    }

    #[inline]
    fn free_slot(&mut self, slot: usize) {
        if slot < MAX_KSTACK_SLOTS {
            self.used[slot / 64] &= !(1u64 << (slot % 64));
        }
    }
}

static KSTACK_ALLOC: IrqSpinLock<KstackAllocator> = IrqSpinLock::new(KstackAllocator::new());

/// Kernel stack backed by `KERNEL_STACK_PAGES` frames with a 4KB unmapped Guard Page directly below it.
pub struct KernelStack {
    slot_idx: usize,
    base_va: usize,
    frames: [PhysAddr; KERNEL_STACK_PAGES],
    leaked: bool,
}

impl KernelStack {
    /// Allocates a new 32 KiB kernel stack preceded by a 4 KiB unmapped Guard Page.
    pub fn alloc() -> Result<Self, Errno> {
        let mut alloc = KSTACK_ALLOC.lock();
        let slot_idx = alloc.alloc_slot()?;
        let slot_base = KSTACK_REGION_BASE
            .checked_add(slot_idx * KSTACK_SLOT_BYTES)
            .ok_or(Errno::ENoMem)?;
        let base_va = slot_base + PAGE_SIZE;
        let mut frames = [PhysAddr::ZERO; KERNEL_STACK_PAGES];

        for i in 0..KERNEL_STACK_PAGES {
            let Some(pa) = FRAME_ALLOCATOR.lock().alloc_zeroed_frame() else {
                for j in 0..i {
                    CurrentMmu::unmap_kernel_stack_page(VirtAddr::new(base_va + j * PAGE_SIZE));
                    FRAME_ALLOCATOR.lock().release_frame(frames[j]);
                }
                alloc.free_slot(slot_idx);
                return Err(Errno::ENoMem);
            };
            frames[i] = pa;
            if let Err(e) = CurrentMmu::map_kernel_stack_page(VirtAddr::new(base_va + i * PAGE_SIZE), pa) {
                FRAME_ALLOCATOR.lock().release_frame(pa);
                for j in 0..i {
                    CurrentMmu::unmap_kernel_stack_page(VirtAddr::new(base_va + j * PAGE_SIZE));
                    FRAME_ALLOCATOR.lock().release_frame(frames[j]);
                }
                alloc.free_slot(slot_idx);
                return Err(e);
            }
        }

        Ok(Self {
            slot_idx,
            base_va,
            frames,
            leaked: false,
        })
    }

    #[inline]
    pub fn top(&self) -> usize {
        (self.base_va + KERNEL_STACK_SIZE) & !15
    }

    #[inline]
    pub fn guard_va(&self) -> usize {
        self.base_va - PAGE_SIZE
    }

    /// Leaks this stack permanently (for AP boot / idle stacks) and returns its 16-byte aligned top VA.
    #[inline]
    pub fn leak_and_top(mut self) -> usize {
        let top = self.top();
        self.leaked = true;
        top
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        if self.leaked {
            return;
        }
        let mut alloc = KSTACK_ALLOC.lock();
        for i in 0..KERNEL_STACK_PAGES {
            CurrentMmu::unmap_kernel_stack_page(VirtAddr::new(self.base_va + i * PAGE_SIZE));
            FRAME_ALLOCATOR.lock().release_frame(self.frames[i]);
        }
        alloc.free_slot(self.slot_idx);
    }
}

#[cfg(feature = "selftest")]
pub fn selftest_kstack_used_slots() -> usize {
    KSTACK_ALLOC.lock().used.iter().map(|w| w.count_ones() as usize).sum()
}
