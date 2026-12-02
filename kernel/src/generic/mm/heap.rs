//! Buddy-Backed Kernel Heap Allocator implementing `GlobalAlloc` with Per-CPU Slab Magazines.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use quark_abi::PhysAddr;
use crate::generic::mm::frame::{FRAME_ALLOCATOR, MAX_ORDER, PAGE_SIZE};
use crate::generic::proc::percpu::MAX_CPUS;
use crate::generic::synch::IrqSpinLock;

const MIN_BLOCK_ALIGN: usize = 16;
const NUM_SIZE_CLASSES: usize = 8;
const SIZE_CLASSES: [usize; NUM_SIZE_CLASSES] = [16, 32, 64, 128, 256, 512, 1024, 1984];
const SLAB_CACHE_CAP: usize = 32;
const SLAB_REFILL_BATCH: usize = 16;
const SLAB_FLUSH_BATCH: usize = 16;
const SLAB_PAGE_MAGIC: u32 = 0x534C_4142;

struct FreeBlock {
    size: usize,
    next: Option<NonNull<FreeBlock>>,
}

#[repr(C)]
struct SlabNode {
    next: Option<NonNull<SlabNode>>,
}

#[repr(C)]
struct SlabPageHeader {
    magic: u32,
    bin_idx: u8,
    from_buddy: bool,
    used_count: u16,
    total_slots: u16,
    local_free: Option<NonNull<SlabNode>>,
    next_page: Option<NonNull<SlabPageHeader>>,
    prev_page: Option<NonNull<SlabPageHeader>>,
}

#[derive(Copy, Clone)]
struct CpuSlabBin {
    ptrs: [*mut u8; SLAB_CACHE_CAP],
    count: u8,
}

impl CpuSlabBin {
    const fn new() -> Self {
        Self {
            ptrs: [core::ptr::null_mut(); SLAB_CACHE_CAP],
            count: 0,
        }
    }
}

#[repr(align(64))]
struct CpuSlabCache {
    bins: [CpuSlabBin; NUM_SIZE_CLASSES],
}

// SAFETY: Access to each CPU cache is serialized by `IrqSpinLock`; cached pointers are valid kernel heap slots.
unsafe impl Send for CpuSlabCache {}

impl CpuSlabCache {
    const fn new() -> Self {
        Self {
            bins: [CpuSlabBin::new(); NUM_SIZE_CLASSES],
        }
    }

    #[inline]
    fn pop(&mut self, bin_idx: usize) -> Option<*mut u8> {
        let bin = &mut self.bins[bin_idx];
        if bin.count == 0 {
            return None;
        }
        bin.count -= 1;
        let idx = bin.count as usize;
        let ptr = bin.ptrs[idx];
        bin.ptrs[idx] = core::ptr::null_mut();
        Some(ptr)
    }

    #[inline]
    fn push(&mut self, bin_idx: usize, ptr: *mut u8) -> bool {
        let bin = &mut self.bins[bin_idx];
        if (bin.count as usize) >= SLAB_CACHE_CAP {
            return false;
        }
        let idx = bin.count as usize;
        bin.ptrs[idx] = ptr;
        bin.count += 1;
        true
    }

    fn pop_batch(&mut self, bin_idx: usize, out: &mut [*mut u8]) -> usize {
        let bin = &mut self.bins[bin_idx];
        let take = (bin.count as usize).min(out.len());
        for slot in out.iter_mut().take(take) {
            bin.count -= 1;
            let idx = bin.count as usize;
            *slot = bin.ptrs[idx];
            bin.ptrs[idx] = core::ptr::null_mut();
        }
        take
    }
}

static PER_CPU_SLABS: [IrqSpinLock<CpuSlabCache>; MAX_CPUS] = [
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
    IrqSpinLock::new(CpuSlabCache::new()),
];

#[inline]
fn percpu_slab_ready() -> bool {
    crate::generic::proc::percpu::PER_CPU[0]
        .online
        .load(core::sync::atomic::Ordering::Acquire)
}

/// Computes the segregated slab bin index (`0..8`) for small allocations (`<= 1984` bytes, align `<= 64`).
#[inline]
fn size_class_index(layout: Layout) -> Option<usize> {
    let req = layout.size().max(layout.align());
    if req <= 16 {
        Some(0)
    } else if req > 1984 || layout.align() > 64 {
        None
    } else if req > 1024 {
        Some(7)
    } else {
        Some((req.next_power_of_two().trailing_zeros() as usize) - 4)
    }
}

#[cfg(feature = "selftest")]
pub fn selftest_slab_slots_per_page(bin_idx: usize) -> usize {
    let class_sz = SIZE_CLASSES[bin_idx.min(NUM_SIZE_CLASSES - 1)];
    let hdr_sz = core::mem::size_of::<SlabPageHeader>();
    let align = core::mem::align_of::<usize>().max(class_sz.min(64));
    let first_off = (hdr_sz + align - 1) & !(align - 1);
    (PAGE_SIZE - first_off) / class_sz
}

/// Hybrid Size-Class Slab + Coalescing Free-List Kernel Heap dynamically grown from Buddy pages.
pub struct Heap {
    head: Option<NonNull<FreeBlock>>,
    partial_pages: [Option<NonNull<SlabPageHeader>>; NUM_SIZE_CLASSES],
    empty_pages: [Option<NonNull<SlabPageHeader>>; NUM_SIZE_CLASSES],
    empty_page_counts: [usize; NUM_SIZE_CLASSES],
    fallback_bins: [Option<NonNull<SlabNode>>; NUM_SIZE_CLASSES],
}

unsafe impl Send for Heap {}

impl Heap {
    pub const fn empty() -> Self {
        Self {
            head: None,
            partial_pages: [None; NUM_SIZE_CLASSES],
            empty_pages: [None; NUM_SIZE_CLASSES],
            empty_page_counts: [0; NUM_SIZE_CLASSES],
            fallback_bins: [None; NUM_SIZE_CLASSES],
        }
    }

    /// Adds a contiguous page region (`[start, start + size)`) into the sorted free list.
    pub unsafe fn add_region(&mut self, start: usize, size: usize) {
        let a_start = (start + MIN_BLOCK_ALIGN - 1) & !(MIN_BLOCK_ALIGN - 1);
        let a_size = (start + size).saturating_sub(a_start) & !(MIN_BLOCK_ALIGN - 1);
        if a_size < core::mem::size_of::<FreeBlock>().max(MIN_BLOCK_ALIGN) {
            return;
        }
        self.insert_coalesced(a_start, a_size);
    }

    unsafe fn insert_coalesced(&mut self, addr: usize, mut size: usize) {
        let mut prev: Option<NonNull<FreeBlock>> = None;
        let mut curr = self.head;

        while let Some(ptr) = curr {
            if ptr.as_ptr() as usize > addr {
                break;
            }
            prev = curr;
            curr = ptr.as_ref().next;
        }

        let mut next_ptr = curr;
        if let Some(next_nn) = curr {
            let next_addr = next_nn.as_ptr() as usize;
            if addr + size == next_addr {
                size += next_nn.as_ref().size;
                next_ptr = next_nn.as_ref().next;
            }
        }

        if let Some(mut prev_nn) = prev {
            let prev_addr = prev_nn.as_ptr() as usize;
            let prev_size = prev_nn.as_ref().size;
            if prev_addr + prev_size == addr {
                prev_nn.as_mut().size += size;
                prev_nn.as_mut().next = next_ptr;
                return;
            }
        }

        let blk = addr as *mut FreeBlock;
        core::ptr::write(blk, FreeBlock { size, next: next_ptr });
        let blk_nn = NonNull::new(blk);
        if let Some(mut prev_nn) = prev {
            prev_nn.as_mut().next = blk_nn;
        } else {
            self.head = blk_nn;
        }
    }

    fn try_alloc(&mut self, needed: usize, align: usize) -> *mut u8 {
        let min_sz = core::mem::size_of::<FreeBlock>().max(MIN_BLOCK_ALIGN);
        let mut prev: Option<NonNull<FreeBlock>> = None;
        let mut curr = self.head;

        while let Some(mut ptr) = curr {
            // SAFETY: Valid FreeBlock inside our free list.
            let (blk_size, blk_next) = unsafe {
                let r = ptr.as_ref();
                (r.size, r.next)
            };
            let addr = ptr.as_ptr() as usize;
            let aligned = (addr + align - 1) & !(align - 1);
            let overhead = aligned - addr;
            let total_req = needed.saturating_add(overhead);

            if blk_size >= total_req {
                let rem = blk_size - total_req;
                let tail_nn = if rem >= min_sz {
                    let nb = (aligned + needed) as *mut FreeBlock;
                    // SAFETY: Tail free slice is 16-byte aligned and >= min_sz.
                    unsafe { core::ptr::write(nb, FreeBlock { size: rem, next: blk_next }); }
                    NonNull::new(nb)
                } else {
                    blk_next
                };

                if overhead >= min_sz {
                    // SAFETY: Prefix free slice stays in place before aligned allocation.
                    unsafe {
                        let m = ptr.as_mut();
                        m.size = overhead;
                        m.next = tail_nn;
                    }
                } else if let Some(mut p) = prev {
                    // SAFETY: Updating previous free link.
                    unsafe { p.as_mut().next = tail_nn; }
                } else {
                    self.head = tail_nn;
                }
                return aligned as *mut u8;
            }
            prev = curr;
            curr = blk_next;
        }
        core::ptr::null_mut()
    }

    unsafe fn list_push_page(head: &mut Option<NonNull<SlabPageHeader>>, mut page: NonNull<SlabPageHeader>) {
        let old_head = *head;
        page.as_mut().prev_page = None;
        page.as_mut().next_page = old_head;
        if let Some(mut next) = old_head {
            next.as_mut().prev_page = Some(page);
        }
        *head = Some(page);
    }

    unsafe fn list_remove_page(head: &mut Option<NonNull<SlabPageHeader>>, mut page: NonNull<SlabPageHeader>) {
        let (prev, next) = {
            let r = page.as_ref();
            (r.prev_page, r.next_page)
        };
        if let Some(mut p) = prev {
            p.as_mut().next_page = next;
        } else {
            *head = next;
        }
        if let Some(mut n) = next {
            n.as_mut().prev_page = prev;
        }
        page.as_mut().prev_page = None;
        page.as_mut().next_page = None;
    }

    unsafe fn init_slab_page(page_va: usize, bin_idx: usize, from_buddy: bool) -> NonNull<SlabPageHeader> {
        let class_sz = SIZE_CLASSES[bin_idx];
        let hdr_sz = core::mem::size_of::<SlabPageHeader>();
        let align = core::mem::align_of::<usize>().max(class_sz.min(64));
        let first_off = (hdr_sz + align - 1) & !(align - 1);
        let count = (PAGE_SIZE - first_off) / class_sz;
        let mut free_head: Option<NonNull<SlabNode>> = None;
        for i in (0..count).rev() {
            let node_ptr = (page_va + first_off + i * class_sz) as *mut SlabNode;
            core::ptr::write(node_ptr, SlabNode { next: free_head });
            free_head = NonNull::new(node_ptr);
        }
        let hdr_ptr = page_va as *mut SlabPageHeader;
        core::ptr::write(
            hdr_ptr,
            SlabPageHeader {
                magic: SLAB_PAGE_MAGIC,
                bin_idx: bin_idx as u8,
                from_buddy,
                used_count: 0,
                total_slots: count as u16,
                local_free: free_head,
                next_page: None,
                prev_page: None,
            },
        );
        NonNull::new_unchecked(hdr_ptr)
    }

    fn pop_slot_from_page(&mut self, bin_idx: usize, mut page: NonNull<SlabPageHeader>, was_empty: bool) -> Option<*mut u8> {
        // SAFETY: `page` is a valid `SlabPageHeader` managed exclusively under `HEAP_ALLOCATOR`.
        unsafe {
            if was_empty {
                Self::list_remove_page(&mut self.empty_pages[bin_idx], page);
                self.empty_page_counts[bin_idx] = self.empty_page_counts[bin_idx].saturating_sub(1);
            }
            let slot = {
                let hdr = page.as_mut();
                let node = hdr.local_free?;
                hdr.local_free = node.as_ref().next;
                hdr.used_count = hdr.used_count.saturating_add(1);
                node.as_ptr() as *mut u8
            };
            let is_full = {
                let hdr = page.as_ref();
                hdr.used_count == hdr.total_slots || hdr.local_free.is_none()
            };
            if !was_empty && is_full {
                Self::list_remove_page(&mut self.partial_pages[bin_idx], page);
            } else if was_empty && !is_full {
                Self::list_push_page(&mut self.partial_pages[bin_idx], page);
            }
            Some(slot)
        }
    }

    fn pop_existing_slab_slot(&mut self, bin_idx: usize) -> Option<*mut u8> {
        if let Some(page) = self.partial_pages[bin_idx] {
            if let Some(slot) = self.pop_slot_from_page(bin_idx, page, false) {
                return Some(slot);
            }
        }
        if let Some(page) = self.empty_pages[bin_idx] {
            if let Some(slot) = self.pop_slot_from_page(bin_idx, page, true) {
                return Some(slot);
            }
        }
        if let Some(node) = self.fallback_bins[bin_idx] {
            // SAFETY: Valid `SlabNode` inside `fallback_bins[bin_idx]`.
            self.fallback_bins[bin_idx] = unsafe { node.as_ref().next };
            return Some(node.as_ptr() as *mut u8);
        }
        None
    }

    fn alloc_slab(&mut self, bin_idx: usize) -> *mut u8 {
        if let Some(slot) = self.pop_existing_slab_slot(bin_idx) {
            return slot;
        }

        let class_sz = SIZE_CLASSES[bin_idx];
        let mut page_va = self.try_alloc(PAGE_SIZE, PAGE_SIZE) as usize;
        let mut from_buddy = false;
        if page_va == 0 {
            if let Some(pa) = FRAME_ALLOCATOR.lock().alloc_order(0) {
                #[cfg(feature = "selftest")]
                HEAP_BUDDY_GROW_FRAMES.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                page_va = crate::hal::phys_to_virt(pa.as_u64());
                from_buddy = true;
            }
        }
        if page_va != 0 {
            // SAFETY: Newly allocated 4KB-aligned page via `try_alloc` or `alloc_order(0)`.
            unsafe {
                let page = Self::init_slab_page(page_va, bin_idx, from_buddy);
                Self::list_push_page(&mut self.empty_pages[bin_idx], page);
                self.empty_page_counts[bin_idx] += 1;
                if let Some(slot) = self.pop_slot_from_page(bin_idx, page, true) {
                    return slot;
                }
            }
        }

        // Last-resort small fragment carve from existing free list if Buddy cannot yield 4KB.
        self.try_alloc(class_sz, class_sz)
    }

    fn alloc_slab_batch(&mut self, bin_idx: usize, out: &mut [*mut u8]) -> usize {
        let mut count = 0usize;
        while count < out.len() {
            if let Some(slot) = self.pop_existing_slab_slot(bin_idx) {
                out[count] = slot;
                count += 1;
            } else {
                break;
            }
        }
        if count == 0 && !out.is_empty() {
            let p = self.alloc_slab(bin_idx);
            if p.is_null() {
                return 0;
            }
            out[0] = p;
            count = 1;
            while count < out.len() {
                if let Some(page) = self.partial_pages[bin_idx] {
                    if let Some(slot) = self.pop_slot_from_page(bin_idx, page, false) {
                        out[count] = slot;
                        count += 1;
                        continue;
                    }
                }
                break;
            }
        }
        count
    }

    fn dealloc_slab_one(&mut self, bin_idx: usize, ptr: *mut u8) {
        let page_va = (ptr as usize) & !(PAGE_SIZE - 1);
        let hdr_sz = core::mem::size_of::<SlabPageHeader>();
        // SAFETY: Any slab allocation resides on a valid kernel RAM page inside direct map / heap backing.
        unsafe {
            let valid_hdr = (ptr as usize) >= page_va + hdr_sz && {
                let hdr_ref = &*(page_va as *const SlabPageHeader);
                hdr_ref.magic == SLAB_PAGE_MAGIC && (hdr_ref.bin_idx as usize) == bin_idx
            };
            if !valid_hdr {
                let node_ptr = ptr as *mut SlabNode;
                core::ptr::write(node_ptr, SlabNode { next: self.fallback_bins[bin_idx] });
                self.fallback_bins[bin_idx] = NonNull::new(node_ptr);
                return;
            }

            let mut page = NonNull::new_unchecked(page_va as *mut SlabPageHeader);
            let (was_full, is_now_empty) = {
                let hdr = page.as_mut();
                let was_full = hdr.used_count == hdr.total_slots || hdr.local_free.is_none();
                let node_ptr = ptr as *mut SlabNode;
                core::ptr::write(node_ptr, SlabNode { next: hdr.local_free });
                hdr.local_free = NonNull::new(node_ptr);
                hdr.used_count = hdr.used_count.saturating_sub(1);
                (was_full, hdr.used_count == 0)
            };

            if is_now_empty {
                if !was_full {
                    Self::list_remove_page(&mut self.partial_pages[bin_idx], page);
                }
                Self::list_push_page(&mut self.empty_pages[bin_idx], page);
                self.empty_page_counts[bin_idx] += 1;

                while self.empty_page_counts[bin_idx] >= 2 {
                    let target = {
                        let mut cur = self.empty_pages[bin_idx];
                        let mut buddy_cand = None;
                        while let Some(c) = cur {
                            if c.as_ref().from_buddy {
                                buddy_cand = Some(c);
                                break;
                            }
                            cur = c.as_ref().next_page;
                        }
                        buddy_cand.or(self.empty_pages[bin_idx])
                    };
                    let Some(mut victim) = target else {
                        break;
                    };
                    Self::list_remove_page(&mut self.empty_pages[bin_idx], victim);
                    self.empty_page_counts[bin_idx] -= 1;
                    let from_buddy = victim.as_ref().from_buddy;
                    victim.as_mut().magic = 0;
                    let victim_va = victim.as_ptr() as usize;
                    if from_buddy {
                        let pa = PhysAddr::new(crate::hal::virt_to_phys(victim_va));
                        if FRAME_ALLOCATOR.lock().release_frame(pa) {
                            #[cfg(feature = "selftest")]
                            HEAP_BUDDY_GROW_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
                        }
                    } else {
                        self.insert_coalesced(victim_va, PAGE_SIZE);
                    }
                }
            } else if was_full {
                Self::list_push_page(&mut self.partial_pages[bin_idx], page);
            }
        }
    }

    fn dealloc_slab_batch(&mut self, bin_idx: usize, ptrs: &[*mut u8]) {
        for &ptr in ptrs {
            if !ptr.is_null() {
                self.dealloc_slab_one(bin_idx, ptr);
            }
        }
    }

    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        if let Some(bin_idx) = size_class_index(layout) {
            return self.alloc_slab(bin_idx);
        }

        let min_sz = core::mem::size_of::<FreeBlock>().max(MIN_BLOCK_ALIGN);
        let needed = (layout.size().max(min_sz) + MIN_BLOCK_ALIGN - 1) & !(MIN_BLOCK_ALIGN - 1);
        let align = layout.align().max(MIN_BLOCK_ALIGN);

        let ptr = self.try_alloc(needed, align);
        if !ptr.is_null() {
            return ptr;
        }

        // Grow heap dynamically from Buddy Allocator without allocating inside Buddy
        let max_buddy_bytes = PAGE_SIZE << MAX_ORDER;
        if needed.saturating_add(align) > max_buddy_bytes {
            return core::ptr::null_mut();
        }
        let pages_needed = ((needed + align + PAGE_SIZE - 1) / PAGE_SIZE).max(16);
        let order = (pages_needed.next_power_of_two().trailing_zeros() as usize).min(MAX_ORDER);
        if let Some(pa) = FRAME_ALLOCATOR.lock().alloc_order(order) {
            #[cfg(feature = "selftest")]
            HEAP_BUDDY_GROW_FRAMES.fetch_add((1usize << order) as isize, core::sync::atomic::Ordering::AcqRel);
            let chunk_bytes = PAGE_SIZE << order;
            // SAFETY: Newly allocated Buddy RAM block accessed via kernel direct map.
            unsafe { self.add_region(crate::hal::phys_to_virt(pa.as_u64()), chunk_bytes); }
            return self.try_alloc(needed, align);
        }
        core::ptr::null_mut()
    }

    pub fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if let Some(bin_idx) = size_class_index(layout) {
            self.dealloc_slab_one(bin_idx, ptr);
            return;
        }
        let min_sz = core::mem::size_of::<FreeBlock>().max(MIN_BLOCK_ALIGN);
        let size = (layout.size().max(min_sz) + MIN_BLOCK_ALIGN - 1) & !(MIN_BLOCK_ALIGN - 1);
        // SAFETY: Valid previously allocated block returned to address-sorted coalescing free list.
        unsafe { self.insert_coalesced(ptr as usize, size); }
    }
}

pub struct LockedHeap(IrqSpinLock<Heap>);

impl LockedHeap {
    pub const fn empty() -> Self {
        Self(IrqSpinLock::new(Heap::empty()))
    }
}

#[cfg(feature = "selftest")]
static HEAP_ALLOC_CALLS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "selftest")]
static HEAP_BUDDY_GROW_FRAMES: core::sync::atomic::AtomicIsize =
    core::sync::atomic::AtomicIsize::new(0);

#[cfg(feature = "selftest")]
pub fn selftest_heap_alloc_count() -> usize {
    HEAP_ALLOC_CALLS.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(feature = "selftest")]
pub fn selftest_heap_grown_frames() -> isize {
    HEAP_BUDDY_GROW_FRAMES.load(core::sync::atomic::Ordering::Acquire)
}

unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[cfg(feature = "selftest")]
        HEAP_ALLOC_CALLS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        if let Some(bin_idx) = size_class_index(layout) {
            if percpu_slab_ready() {
                let cpu = crate::generic::proc::percpu::current_cpu_index();
                if let Some(ptr) = PER_CPU_SLABS[cpu].lock().pop(bin_idx) {
                    return ptr;
                }
                let mut batch = [core::ptr::null_mut(); SLAB_REFILL_BATCH];
                let count = self.0.lock().alloc_slab_batch(bin_idx, &mut batch);
                if count == 0 {
                    return core::ptr::null_mut();
                }
                let ret = batch[count - 1];
                if count > 1 {
                    let mut excess = [core::ptr::null_mut(); SLAB_REFILL_BATCH];
                    let mut excess_n = 0usize;
                    {
                        let mut cache = PER_CPU_SLABS[cpu].lock();
                        for &p in &batch[..count - 1] {
                            if !cache.push(bin_idx, p) {
                                excess[excess_n] = p;
                                excess_n += 1;
                            }
                        }
                    }
                    if excess_n > 0 {
                        self.0.lock().dealloc_slab_batch(bin_idx, &excess[..excess_n]);
                    }
                }
                return ret;
            }
        }
        self.0.lock().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if let Some(bin_idx) = size_class_index(layout) {
            if percpu_slab_ready() {
                let cpu = crate::generic::proc::percpu::current_cpu_index();
                let mut flush = [core::ptr::null_mut(); SLAB_FLUSH_BATCH];
                let mut flush_n = 0usize;
                {
                    let mut cache = PER_CPU_SLABS[cpu].lock();
                    if !cache.push(bin_idx, ptr) {
                        flush_n = cache.pop_batch(bin_idx, &mut flush);
                        let _ = cache.push(bin_idx, ptr);
                    }
                }
                if flush_n > 0 {
                    self.0.lock().dealloc_slab_batch(bin_idx, &flush[..flush_n]);
                }
                return;
            }
        }
        self.0.lock().dealloc(ptr, layout)
    }
}

#[global_allocator]
pub static HEAP_ALLOCATOR: LockedHeap = LockedHeap::empty();

/// Pre-seeds kernel heap with a 1 MiB (order 8) contiguous region from Buddy Allocator.
pub fn init_kernel_heap() {
    if let Some(pa) = FRAME_ALLOCATOR.lock().alloc_order(8) {
        // SAFETY: Initial 1 MiB Buddy backing block for kernel heap via kernel direct map.
        unsafe { HEAP_ALLOCATOR.0.lock().add_region(crate::hal::phys_to_virt(pa.as_u64()), PAGE_SIZE << 8); }
    }
}
