//! Physical Frame Buddy Allocator (Order 0 = 4KB .. Order 12 = 16MB) with Reference Counting.
//!
//! Pure `#![no_std]` implementation using zero heap allocations (`alloc` crate independent)
//! and dynamically placed metadata carved from the first boot-mapped RAM region so kernels
//! support 1 GiB - 8 GiB+ physical RAM without bloating `.bss`.

use quark_abi::boot::{MemMap, MemType};
use quark_abi::PhysAddr;
use crate::generic::synch::IrqSpinLock;

pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SHIFT: usize = 12;
pub const MAX_ORDER: usize = 12; // 2^12 * 4KB = 16MB
pub const KERNEL_MIN_RESERVE_FRAMES: usize = 256; // 1 MiB minimum kernel heap/PT reserve
const MAX_FRAMES: usize = 2_097_152; // Covers up to 8 GiB physical RAM span
const NONE_IDX: u32 = u32::MAX;

const META_FREE: u8 = 0x80;

#[inline]
const fn align64(n: usize) -> usize {
    (n + 63) & !63
}

/// Order-0..=12 Buddy Allocator managing 4KB..=16MB physical page blocks and per-frame refcounts.
pub struct FrameAllocator {
    free_heads: [u32; MAX_ORDER + 1],
    next_link_ptr: *mut u32,
    prev_link_ptr: *mut u32,
    meta_ptr: *mut u8,
    refcounts_ptr: *mut u32,
    base_paddr: u64,
    total_frames: usize,
    free_frames: usize,
}

// SAFETY: Access is serialized via `FRAME_ALLOCATOR: IrqSpinLock<FrameAllocator>`.
unsafe impl Send for FrameAllocator {}

impl FrameAllocator {
    pub const fn new() -> Self {
        Self {
            free_heads: [NONE_IDX; MAX_ORDER + 1],
            next_link_ptr: core::ptr::null_mut(),
            prev_link_ptr: core::ptr::null_mut(),
            meta_ptr: core::ptr::null_mut(),
            refcounts_ptr: core::ptr::null_mut(),
            base_paddr: 0,
            total_frames: 0,
            free_frames: 0,
        }
    }

    #[inline(always)]
    fn next_link(&self) -> &[u32] {
        // SAFETY: Initialized for `total_frames` elements before use.
        unsafe { core::slice::from_raw_parts(self.next_link_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn next_link_mut(&mut self) -> &mut [u32] {
        // SAFETY: Initialized for `total_frames` elements with exclusive `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.next_link_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn prev_link(&self) -> &[u32] {
        // SAFETY: Initialized for `total_frames` elements before use.
        unsafe { core::slice::from_raw_parts(self.prev_link_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn prev_link_mut(&mut self) -> &mut [u32] {
        // SAFETY: Initialized for `total_frames` elements with exclusive `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.prev_link_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn meta(&self) -> &[u8] {
        // SAFETY: Initialized for `total_frames` elements before use.
        unsafe { core::slice::from_raw_parts(self.meta_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn meta_mut(&mut self) -> &mut [u8] {
        // SAFETY: Initialized for `total_frames` elements with exclusive `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.meta_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn refcounts(&self) -> &[u32] {
        // SAFETY: Initialized for `total_frames` elements before use.
        unsafe { core::slice::from_raw_parts(self.refcounts_ptr, self.total_frames) }
    }

    #[inline(always)]
    fn refcounts_mut(&mut self) -> &mut [u32] {
        // SAFETY: Initialized for `total_frames` elements with exclusive `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.refcounts_ptr, self.total_frames) }
    }

    pub fn init(&mut self, memmap: &MemMap, res_start: PhysAddr, res_end: PhysAddr) {
        self.init_with_reserves(memmap, &[(res_start.as_u64(), res_end.as_u64())]);
    }

    /// Initializes Buddy metadata arrays dynamically inside the boot-mapped 1 GiB RAM window
    /// while avoiding all kernel, DTB, and initrd reserved physical spans.
    pub fn init_with_reserves(&mut self, memmap: &MemMap, reserves: &[(u64, u64)]) {
        if memmap.cnt == 0 {
            return;
        }
        let (mut min_base, mut max_end) = (u64::MAX, 0u64);
        let mut first_avail = u64::MAX;
        for z in &memmap.zones[..memmap.cnt] {
            if z.mem_type == MemType::Available && z.size > 0 {
                if first_avail == u64::MAX {
                    first_avail = z.start.as_u64();
                }
                min_base = min_base.min(z.start.as_u64());
                max_end = max_end.max(z.start.as_u64().saturating_add(z.size));
            }
        }
        if min_base == u64::MAX {
            return;
        }

        let max_order_align = ((PAGE_SIZE << MAX_ORDER) as u64) - 1;
        self.base_paddr = min_base & !max_order_align;
        self.total_frames = (((max_end - self.base_paddr) as usize) / PAGE_SIZE).min(MAX_FRAMES);
        if self.total_frames == 0 {
            return;
        }

        let bytes_next = align64(self.total_frames * core::mem::size_of::<u32>());
        let bytes_prev = align64(self.total_frames * core::mem::size_of::<u32>());
        let bytes_meta = align64(self.total_frames * core::mem::size_of::<u8>());
        let bytes_refs = align64(self.total_frames * core::mem::size_of::<u32>());
        let total_meta_bytes =
            ((bytes_next + bytes_prev + bytes_meta + bytes_refs + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)) as u64;

        // Allow metadata placement anywhere in direct-mapped RAM (init_paging already ran up to 256 GiB).
        const DIRECT_MAP_END: u64 = 256u64 * 1024 * 1024 * 1024;
        let min_meta_start = reserves
            .first()
            .map(|&(s, _)| s)
            .filter(|&s| s >= min_base)
            .unwrap_or(first_avail)
            .min(self.base_paddr + 0x100_000);

        let mut meta_pa = None;
        'zone_loop: for z in &memmap.zones[..memmap.cnt] {
            if z.mem_type != MemType::Available || z.size == 0 {
                continue;
            }
            let z_start = z.start.as_u64().max(min_meta_start).max(self.base_paddr + 0x100_000);
            let z_end = z.start.as_u64().saturating_add(z.size).min(DIRECT_MAP_END);
            if z_end <= z_start {
                continue;
            }
            let mut cand = (z_start + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
            while cand.saturating_add(total_meta_bytes) <= z_end {
                let cand_end = cand + total_meta_bytes;
                let mut bumped = false;
                for &(rs, re) in reserves {
                    if re > rs && cand < re && cand_end > rs {
                        cand = (re + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
                        bumped = true;
                        break;
                    }
                }
                if !bumped {
                    meta_pa = Some(cand);
                    break 'zone_loop;
                }
            }
        }

        let Some(meta_paddr) = meta_pa else {
            self.total_frames = 0;
            return;
        };

        let meta_va = crate::hal::phys_to_virt(meta_paddr);
        self.next_link_ptr = meta_va as *mut u32;
        self.prev_link_ptr = (meta_va + bytes_next) as *mut u32;
        self.meta_ptr = (meta_va + bytes_next + bytes_prev) as *mut u8;
        self.refcounts_ptr = (meta_va + bytes_next + bytes_prev + bytes_meta) as *mut u32;

        self.free_frames = 0;
        self.free_heads.fill(NONE_IDX);
        self.next_link_mut().fill(NONE_IDX);
        self.prev_link_mut().fill(NONE_IDX);
        self.meta_mut().fill(0);
        self.refcounts_mut().fill(0);

        for z in &memmap.zones[..memmap.cnt] {
            if z.mem_type == MemType::Available {
                self.mark_range_free(z.start.as_u64(), z.start.as_u64().saturating_add(z.size));
            }
        }
        for z in &memmap.zones[..memmap.cnt] {
            if z.mem_type == MemType::Reserved && z.size > 0 {
                self.reserve_range(z.start.as_u64(), z.start.as_u64().saturating_add(z.size));
            }
        }
        for &(rs, re) in reserves {
            if re > rs {
                self.reserve_range(rs, re);
            }
        }
        self.reserve_range(self.base_paddr, self.base_paddr + 0x100_000);
        self.reserve_range(meta_paddr, meta_paddr + total_meta_bytes);
    }

    fn list_push(&mut self, order: usize, idx: usize) {
        let old_head = self.free_heads[order];
        self.prev_link_mut()[idx] = NONE_IDX;
        self.next_link_mut()[idx] = old_head;
        if old_head != NONE_IDX {
            self.prev_link_mut()[old_head as usize] = idx as u32;
        }
        self.free_heads[order] = idx as u32;
        self.meta_mut()[idx] = META_FREE | (order as u8);
    }

    fn list_remove(&mut self, order: usize, idx: usize) {
        let prev = self.prev_link()[idx];
        let next = self.next_link()[idx];
        if prev != NONE_IDX {
            self.next_link_mut()[prev as usize] = next;
        } else {
            self.free_heads[order] = next;
        }
        if next != NONE_IDX {
            self.prev_link_mut()[next as usize] = prev;
        }
        self.prev_link_mut()[idx] = NONE_IDX;
        self.next_link_mut()[idx] = NONE_IDX;
        self.meta_mut()[idx] = 0;
    }

    fn buddy_free_block(&mut self, mut idx: usize, mut order: usize) {
        let pages = 1usize << order;
        self.free_frames += pages;

        while order < MAX_ORDER {
            let buddy = idx ^ (1usize << order);
            let span = 1usize << order;
            if buddy + span > self.total_frames {
                break;
            }
            if self.meta()[buddy] != (META_FREE | (order as u8)) {
                break;
            }
            self.list_remove(order, buddy);
            idx = idx.min(buddy);
            order += 1;
        }
        self.list_push(order, idx);
    }

    fn mark_range_free(&mut self, start: u64, end: u64) {
        let (i0, i1) = self.addr_range_indices(start, end);
        let mut idx = i0;
        while idx < i1 {
            let mut order = 0usize;
            while order < MAX_ORDER {
                let next_span = 1usize << (order + 1);
                if (idx & (next_span - 1)) != 0 || idx + next_span > i1 {
                    break;
                }
                order += 1;
            }
            let span = 1usize << order;
            let mut clean = true;
            for j in idx..idx + span {
                if self.meta()[j] != 0 || self.refcounts()[j] != 0 {
                    clean = false;
                    break;
                }
            }
            if clean {
                self.buddy_free_block(idx, order);
                idx += span;
            } else {
                if (self.meta()[idx] & META_FREE) == 0 && self.refcounts()[idx] == 0 {
                    self.buddy_free_block(idx, 0);
                }
                idx += 1;
            }
        }
    }

    pub fn reserve_range(&mut self, start: u64, end: u64) {
        if self.total_frames == 0 {
            return;
        }
        let (i0, i1) = self.addr_range_indices(start, end);
        for idx in i0..i1 {
            self.reserve_single_frame(idx);
        }
    }

    fn reserve_single_frame(&mut self, idx: usize) {
        for order in 0..=MAX_ORDER {
            let head = idx & !((1usize << order) - 1);
            if self.meta()[head] == (META_FREE | (order as u8)) {
                self.list_remove(order, head);
                let mut cur_head = head;
                let mut cur_order = order;
                while cur_order > 0 {
                    cur_order -= 1;
                    let half = 1usize << cur_order;
                    if idx < cur_head + half {
                        self.list_push(cur_order, cur_head + half);
                    } else {
                        self.list_push(cur_order, cur_head);
                        cur_head += half;
                    }
                }
                self.free_frames = self.free_frames.saturating_sub(1);
                self.meta_mut()[idx] = 0;
                self.refcounts_mut()[idx] = 1;
                return;
            }
        }
        if self.refcounts()[idx] == 0 {
            self.refcounts_mut()[idx] = 1;
        }
    }

    fn addr_range_indices(&self, start: u64, end: u64) -> (usize, usize) {
        let max_addr = self.base_paddr + (self.total_frames * PAGE_SIZE) as u64;
        let (s, e) = (start.max(self.base_paddr), end.min(max_addr));
        if e <= s {
            return (0, 0);
        }
        let i0 = ((s - self.base_paddr) / PAGE_SIZE as u64) as usize;
        let i1 = (((e - self.base_paddr) + PAGE_SIZE as u64 - 1) / PAGE_SIZE as u64) as usize;
        (i0, i1.min(self.total_frames))
    }

    /// Allocates `2^order` contiguous 4KB physical pages (`order 0 = 4KB .. order 9 = 2MB`).
    pub fn alloc_order(&mut self, order: usize) -> Option<PhysAddr> {
        if self.total_frames == 0 || order > MAX_ORDER || (1usize << order) > self.free_frames {
            return None;
        }
        let found_order = (order..=MAX_ORDER).find(|&o| self.free_heads[o] != NONE_IDX)?;
        let head = self.free_heads[found_order] as usize;
        self.list_remove(found_order, head);

        let mut cur_order = found_order;
        while cur_order > order {
            cur_order -= 1;
            let right = head + (1usize << cur_order);
            self.list_push(cur_order, right);
        }

        let count = 1usize << order;
        for i in 0..count {
            self.meta_mut()[head + i] = 0;
            self.refcounts_mut()[head + i] = 1;
        }
        self.free_frames -= count;
        Some(PhysAddr::new(self.base_paddr + (head * PAGE_SIZE) as u64))
    }

    /// Frees an entire `2^order` block allocated via `alloc_order`.
    pub fn free_order(&mut self, paddr: PhysAddr, order: usize) {
        if self.total_frames == 0 || order > MAX_ORDER {
            return;
        }
        let Some(idx) = self.pa_to_idx(paddr) else { return; };
        let count = 1usize << order;
        if idx + count > self.total_frames || (idx & (count - 1)) != 0 {
            return;
        }
        for i in 0..count {
            if (self.meta()[idx + i] & META_FREE) != 0 || self.refcounts()[idx + i] != 1 {
                crate::kprintln!(
                    "[mm] WARN: ignored invalid/double free_order(pa={:#x}, order={})",
                    paddr.as_u64(),
                    order
                );
                return;
            }
        }
        for i in 0..count {
            self.refcounts_mut()[idx + i] = 0;
            self.meta_mut()[idx + i] = 0;
        }
        self.buddy_free_block(idx, order);
    }

    pub fn alloc_frame(&mut self) -> Option<PhysAddr> {
        self.alloc_order(0)
    }

    pub fn alloc_zeroed_frame(&mut self) -> Option<PhysAddr> {
        let pa = self.alloc_frame()?;
        // SAFETY: Newly allocated 4KB RAM page accessed via kernel higher-half direct map.
        unsafe { core::ptr::write_bytes(crate::hal::phys_to_virt(pa.as_u64()) as *mut u8, 0, PAGE_SIZE); }
        Some(pa)
    }

    /// Number of free frames above the minimum 1 MiB kernel heap/page-table reserve.
    #[inline]
    pub fn user_allocatable_frames(&self) -> usize {
        self.free_frames.saturating_sub(KERNEL_MIN_RESERVE_FRAMES)
    }

    /// Allocates a zeroed 4KB frame for userspace while preserving `KERNEL_MIN_RESERVE_FRAMES`.
    pub fn alloc_user_zeroed_frame(&mut self) -> Option<PhysAddr> {
        if self.free_frames <= KERNEL_MIN_RESERVE_FRAMES {
            return None;
        }
        self.alloc_zeroed_frame()
    }

    /// Allocates `count` contiguous 4KB frames for userspace/DMA while preserving the kernel reserve.
    pub fn alloc_user_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.user_allocatable_frames() < count {
            return None;
        }
        self.alloc_contiguous(count)
    }

    /// Allocates `count` contiguous 4KB frames aligned physically to `align_pages` * `PAGE_SIZE`
    /// while preserving `KERNEL_MIN_RESERVE_FRAMES`.
    pub fn alloc_user_contiguous_aligned(&mut self, count: usize, align_pages: usize) -> Option<PhysAddr> {
        if self.total_frames == 0 || count == 0 || self.user_allocatable_frames() < count {
            return None;
        }
        let align = align_pages.max(1);
        if !align.is_power_of_two() {
            return None;
        }
        if align == 1 {
            return self.alloc_contiguous(count);
        }
        let phys_align = (align as u64).checked_mul(PAGE_SIZE as u64)?;
        if count == 512 && align == 512 && (self.base_paddr & (phys_align - 1)) == 0 {
            if let Some(pa) = self.alloc_order(9) {
                return Some(pa);
            }
        }
        self.alloc_contiguous_aligned_scan(count, phys_align)
    }

    fn alloc_contiguous_aligned_scan(&mut self, count: usize, phys_align: u64) -> Option<PhysAddr> {
        let mut run_start = 0usize;
        let mut run_end = 0usize;
        let mut chosen_start = None;
        let mut idx = 0usize;

        while idx < self.total_frames {
            let m = self.meta()[idx];
            if (m & META_FREE) != 0 {
                let o = (m & 0x7F) as usize;
                let span = 1usize << o;
                if idx != run_end {
                    run_start = idx;
                }
                run_end = idx + span;

                let rs_pa = self.base_paddr + (run_start * PAGE_SIZE) as u64;
                let aligned_pa = rs_pa.checked_add(phys_align - 1)? & !(phys_align - 1);
                let aligned_idx = ((aligned_pa - self.base_paddr) / PAGE_SIZE as u64) as usize;
                if aligned_idx >= run_start && run_end.saturating_sub(aligned_idx) >= count {
                    chosen_start = Some(aligned_idx);
                    break;
                }
                idx += span;
            } else {
                idx += 1;
                run_start = idx;
                run_end = idx;
            }
        }

        let aligned_idx = chosen_start?;
        let alloc_end = aligned_idx + count;
        let mut cur = run_start;
        while cur < alloc_end {
            let o = (self.meta()[cur] & 0x7F) as usize;
            let span = 1usize << o;
            if cur + span <= aligned_idx {
                cur += span;
                continue;
            }
            self.list_remove(o, cur);
            self.free_frames -= span;
            let keep_start = cur.max(aligned_idx);
            let keep_end = (cur + span).min(alloc_end);
            for pre in cur..keep_start {
                self.meta_mut()[pre] = 0;
                self.refcounts_mut()[pre] = 0;
                self.buddy_free_block(pre, 0);
            }
            for j in keep_start..keep_end {
                self.meta_mut()[j] = 0;
                self.refcounts_mut()[j] = 1;
            }
            for tail in keep_end..(cur + span) {
                self.meta_mut()[tail] = 0;
                self.refcounts_mut()[tail] = 0;
                self.buddy_free_block(tail, 0);
            }
            cur += span;
        }

        Some(PhysAddr::new(self.base_paddr + (aligned_idx * PAGE_SIZE) as u64))
    }

    /// Allocates `count` contiguous 4KB frames, using buddy orders up to `MAX_ORDER`
    /// and falling back to scanning adjacent free buddy spans when fragmented or > `MAX_ORDER`.
    pub fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.total_frames == 0 || count == 0 || count > self.free_frames {
            return None;
        }
        if count == 1 {
            return self.alloc_order(0);
        }
        if count <= (1usize << MAX_ORDER) {
            let order = count.next_power_of_two().trailing_zeros() as usize;
            if order <= MAX_ORDER {
                if let Some(pa) = self.alloc_order(order) {
                    let head = self.pa_to_idx(pa)?;
                    let total = 1usize << order;
                    for tail_idx in (head + count)..(head + total) {
                        self.refcounts_mut()[tail_idx] = 0;
                        self.meta_mut()[tail_idx] = 0;
                        self.buddy_free_block(tail_idx, 0);
                    }
                    return Some(pa);
                }
            }
        }
        self.alloc_contiguous_scan(count)
    }

    fn alloc_contiguous_scan(&mut self, count: usize) -> Option<PhysAddr> {
        let mut run_start = 0usize;
        let mut run_end = 0usize;
        let mut idx = 0usize;
        while idx < self.total_frames {
            let m = self.meta()[idx];
            if (m & META_FREE) != 0 {
                let o = (m & 0x7F) as usize;
                let span = 1usize << o;
                if idx != run_end {
                    run_start = idx;
                }
                run_end = idx + span;
                if run_end - run_start >= count {
                    break;
                }
                idx += span;
            } else {
                idx += 1;
                run_start = idx;
                run_end = idx;
            }
        }
        if run_end.saturating_sub(run_start) < count {
            return None;
        }

        let alloc_end = run_start + count;
        let mut cur = run_start;
        while cur < alloc_end {
            let o = (self.meta()[cur] & 0x7F) as usize;
            let span = 1usize << o;
            self.list_remove(o, cur);
            self.free_frames -= span;
            let keep_end = (cur + span).min(alloc_end);
            for j in cur..keep_end {
                self.meta_mut()[j] = 0;
                self.refcounts_mut()[j] = 1;
            }
            for tail in keep_end..(cur + span) {
                self.meta_mut()[tail] = 0;
                self.refcounts_mut()[tail] = 0;
                self.buddy_free_block(tail, 0);
            }
            cur += span;
        }

        Some(PhysAddr::new(self.base_paddr + (run_start * PAGE_SIZE) as u64))
    }

    pub fn retain_frame(&mut self, paddr: PhysAddr) {
        if let Some(idx) = self.pa_to_idx(paddr) {
            self.refcounts_mut()[idx] = self.refcounts()[idx].saturating_add(1);
        }
    }

    pub fn release_frame(&mut self, paddr: PhysAddr) -> bool {
        let Some(idx) = self.pa_to_idx(paddr) else { return false; };
        let rc = self.refcounts()[idx];
        if rc == u32::MAX {
            return false;
        }
        if rc > 1 {
            self.refcounts_mut()[idx] = rc - 1;
            return false;
        }
        if rc == 1 {
            self.refcounts_mut()[idx] = 0;
            self.meta_mut()[idx] = 0;
            self.buddy_free_block(idx, 0);
            return true;
        }
        false
    }

    pub fn refcount(&self, paddr: PhysAddr) -> usize {
        self.pa_to_idx(paddr).map(|idx| self.refcounts()[idx] as usize).unwrap_or(0)
    }

    pub fn free_frame(&mut self, paddr: PhysAddr) {
        let _ = self.release_frame(paddr);
    }

    pub fn free_count(&self) -> usize {
        self.free_frames
    }

    #[inline]
    fn pa_to_idx(&self, paddr: PhysAddr) -> Option<usize> {
        if self.total_frames == 0 {
            return None;
        }
        let addr = paddr.align_down(PAGE_SIZE as u64).as_u64();
        if addr < self.base_paddr {
            return None;
        }
        let idx = ((addr - self.base_paddr) / PAGE_SIZE as u64) as usize;
        (idx < self.total_frames).then_some(idx)
    }
}

pub static FRAME_ALLOCATOR: IrqSpinLock<FrameAllocator> = IrqSpinLock::new(FrameAllocator::new());
