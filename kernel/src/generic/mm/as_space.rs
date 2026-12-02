//! Isolated Virtual Address Space, Memory Areas, and Shared Memory.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use quark_abi::ddi::DmaSgEntry;
use quark_abi::mm::AreaFlags;
use quark_abi::{Asid, Errno, PhysAddr, VirtAddr};
use crate::generic::mm::{alloc_asid_epoch, resolve_asid, VmoObject, FRAME_ALLOCATOR, PAGE_SIZE};
use crate::generic::synch::Mutex;
use crate::hal::{CurrentMmu, MmuHal, PageSize};

#[cfg(target_arch = "riscv64")]
pub const USER_VA_LIMIT: usize = 0x0000_0040_0000_0000; // Sv39 256 GiB user half
#[cfg(not(target_arch = "riscv64"))]
pub const USER_VA_LIMIT: usize = 0x0000_8000_0000_0000; // AArch64 TTBR0 half

/// Maximum number of virtual memory areas allowed per task (OOM/DoS quota).
pub const MAX_AREAS_PER_TASK: usize = 1024;
pub const ASLR_MMAP_WINDOW_BASE: usize = 0x1_0000_0000;
pub const ASLR_MMAP_ENTROPY_BITS: u32 = 18;

static ASLR_MMAP_SEQ: AtomicU64 = AtomicU64::new(0xA076_1D64_78BD_642F);

fn compute_aslr_mmap_base() -> usize {
    use crate::hal::CpuHal;

    let hw = crate::hal::CurrentCpu::hw_random_u64().unwrap_or(0);
    let ts = crate::hal::CurrentCpu::monotonic_ns();
    let seq = ASLR_MMAP_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut x = hw ^ ts ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if x == 0 {
        x = 0xD1B5_4A32_D192_ED03;
    }
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let page_idx = (x as usize) & ((1usize << ASLR_MMAP_ENTROPY_BITS) - 1);
    ASLR_MMAP_WINDOW_BASE + (page_idx * PAGE_SIZE)
}

#[inline]
pub fn is_valid_user_range(start: usize, size: usize) -> bool {
    if size == 0 || start < PAGE_SIZE {
        return false;
    }
    let Some(end) = start.checked_add(size) else { return false; };
    end <= USER_VA_LIMIT
}

#[derive(Clone)]
pub struct AsArea {
    pub start: VirtAddr,
    pub size: usize,
    pub vmo_offset: usize,
    pub flags: AreaFlags,
    pub vmo: Arc<Mutex<VmoObject>>,
}

impl core::fmt::Debug for AsArea {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsArea")
            .field("start", &self.start)
            .field("size", &self.size)
            .field("vmo_offset", &self.vmo_offset)
            .field("flags", &self.flags)
            .field("vmo", &(Arc::as_ptr(&self.vmo) as usize))
            .finish()
    }
}

impl AsArea {
    pub fn paddr(&self) -> PhysAddr {
        self.vmo.lock().first_paddr()
    }
}

pub struct PinnedPages {
    pub entries: Vec<DmaSgEntry>,
    pub frames: Vec<PhysAddr>,
    pub is_mmio: bool,
}

pub struct AddressSpace {
    pub root_pt: PhysAddr,
    pub owns_pgtable: bool,
    pub asid_epoch: Option<Arc<AtomicU64>>,
    pub aslr_mmap_base: usize,
    pub areas: BTreeMap<usize, AsArea>,
}

impl AddressSpace {
    pub fn new(root_pt: PhysAddr) -> Self {
        let pt = if root_pt.as_u64() == 0 { CurrentMmu::kernel_pgtable() } else { root_pt };
        Self {
            root_pt: pt,
            owns_pgtable: false,
            asid_epoch: None,
            aslr_mmap_base: ASLR_MMAP_WINDOW_BASE,
            areas: BTreeMap::new(),
        }
    }

    pub fn new_user() -> Result<Self, Errno> {
        let root_pt = CurrentMmu::create_user_pgtable().ok_or(Errno::ENoMem)?;
        let epoch = Arc::new(AtomicU64::new(alloc_asid_epoch()));
        let aslr_mmap_base = compute_aslr_mmap_base();
        Ok(Self {
            root_pt,
            owns_pgtable: true,
            asid_epoch: Some(epoch),
            aslr_mmap_base,
            areas: BTreeMap::new(),
        })
    }

    /// Returns the randomized per-task mmap/SHM/MMIO search hint (`0x1_0000_0000 .. 0x1_4000_0000`).
    #[inline]
    pub fn aslr_mmap_hint(&self) -> usize {
        self.aslr_mmap_base
    }

    #[inline]
    pub fn asid(&self) -> Asid {
        self.asid_epoch
            .as_ref()
            .map(|c| resolve_asid(c))
            .unwrap_or(Asid(0))
    }

    #[inline]
    fn check_area_quota(&self) -> Result<(), Errno> {
        if self.areas.len() >= MAX_AREAS_PER_TASK {
            return Err(Errno::ENoMem);
        }
        Ok(())
    }

    #[inline]
    fn find_area_key(&self, addr: VirtAddr) -> Option<usize> {
        let v = addr.as_usize();
        let (&key, area) = self.areas.range(..=v).next_back()?;
        (v < key.saturating_add(area.size)).then_some(key)
    }

    pub fn check_overlap(&self, start: VirtAddr, size: usize) -> Result<(), Errno> {
        let s = start.as_usize();
        let e = s.checked_add(size).ok_or(Errno::EInval)?;
        if let Some((&prev_start, prev)) = self.areas.range(..s).next_back() {
            if prev_start.saturating_add(prev.size) > s {
                return Err(Errno::EExist);
            }
        }
        if self.areas.range(s..e).next().is_some() {
            return Err(Errno::EExist);
        }
        Ok(())
    }

    fn rollback_mapped_run(root_pt: PhysAddr, run_start: usize, run_frames: &mut Vec<PhysAddr>) {
        if !run_frames.is_empty() {
            let mut fa = FRAME_ALLOCATOR.lock();
            for (i, pa) in run_frames.drain(..).enumerate() {
                let _ = CurrentMmu::unmap_user_page(root_pt, VirtAddr::new(run_start + i * PAGE_SIZE));
                fa.release_frame(pa);
            }
        }
    }

    /// Allocates physical frames and maps a new isolated user memory area.
    pub fn map_area(&mut self, start: VirtAddr, size: usize, flags: AreaFlags) -> Result<(), Errno> {
        let aligned_start = start.align_down(PAGE_SIZE);
        let pages = (start.as_usize() - aligned_start.as_usize())
            .checked_add(size)
            .and_then(|s| s.checked_add(PAGE_SIZE - 1))
            .ok_or(Errno::EInval)?
            / PAGE_SIZE;
        let aligned_size = pages.checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
        if !is_valid_user_range(aligned_start.as_usize(), aligned_size) {
            return Err(Errno::EInval);
        }
        self.check_overlap(aligned_start, aligned_size)?;
        self.check_area_quota()?;

        // Demand-paged virtual reservation: allocate zero physical frames until first fault/pin.
        if flags.contains(AreaFlags::LATE_RESERVE)
            && !flags.contains(AreaFlags::DEVICE)
            && !flags.contains(AreaFlags::HUGE_2M)
        {
            self.areas.insert(
                aligned_start.as_usize(),
                AsArea {
                    start: aligned_start,
                    size: aligned_size,
                    vmo_offset: 0,
                    flags: flags | AreaFlags::USER,
                    vmo: Arc::new(Mutex::new(VmoObject::new_lazy(aligned_size))),
                },
            );
            return Ok(());
        }

        let mut frames = Vec::new();
        frames.try_reserve_exact(pages).map_err(|_| Errno::ENoMem)?;
        for i in 0..pages {
            let pa_opt = FRAME_ALLOCATOR.lock().alloc_user_zeroed_frame();
            let Some(pa) = pa_opt else {
                Self::rollback_mapped_run(self.root_pt, aligned_start.as_usize(), &mut frames);
                return Err(Errno::ENoMem);
            };
            let va = aligned_start.offset(i * PAGE_SIZE);
            if let Err(e) = CurrentMmu::map_user_page(self.root_pt, va, pa, flags | AreaFlags::USER) {
                FRAME_ALLOCATOR.lock().release_frame(pa);
                Self::rollback_mapped_run(self.root_pt, aligned_start.as_usize(), &mut frames);
                return Err(e);
            }
            frames.push(pa);
        }
        self.areas.insert(
            aligned_start.as_usize(),
            AsArea {
                start: aligned_start,
                size: aligned_size,
                vmo_offset: 0,
                flags: flags | AreaFlags::USER,
                vmo: Arc::new(Mutex::new(VmoObject::new_backed(aligned_size, false, false, frames))),
            },
        );
        CurrentMmu::flush_tlb_asid(self.asid());
        Ok(())
    }

    pub fn create_area(&mut self, start: VirtAddr, size: usize, flags: AreaFlags) -> Result<(), Errno> {
        self.map_area(start, size, flags)
    }

    /// Reserves an unmapped guard page at `guard_base` and maps `stack_size` RW user pages at `stack_base`.
    pub fn map_user_stack(
        &mut self,
        guard_base: VirtAddr,
        stack_base: VirtAddr,
        stack_size: usize,
    ) -> Result<(), Errno> {
        if (guard_base.as_usize() & (PAGE_SIZE - 1)) != 0 || stack_size == 0 {
            return Err(Errno::EInval);
        }
        let guard_end = guard_base.as_usize().checked_add(PAGE_SIZE).ok_or(Errno::EInval)?;
        if stack_base.as_usize() != guard_end {
            return Err(Errno::EInval);
        }
        let aligned_stack_size = stack_size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(Errno::EInval)?
            & !(PAGE_SIZE - 1);
        let total = PAGE_SIZE.checked_add(aligned_stack_size).ok_or(Errno::EInval)?;
        if !is_valid_user_range(guard_base.as_usize(), total) {
            return Err(Errno::EInval);
        }
        self.check_overlap(guard_base, total)?;
        if self.areas.len().saturating_add(2) > MAX_AREAS_PER_TASK {
            return Err(Errno::ENoMem);
        }
        self.map_area(
            stack_base,
            aligned_stack_size,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
        )?;
        self.areas.insert(
            guard_base.as_usize(),
            AsArea {
                start: guard_base,
                size: PAGE_SIZE,
                vmo_offset: 0,
                flags: AreaFlags::empty(),
                vmo: Arc::new(Mutex::new(VmoObject::new_backed(
                    PAGE_SIZE,
                    false,
                    false,
                    Vec::new(),
                ))),
            },
        );
        Ok(())
    }

    /// Unmaps a user stack area and any immediately preceding empty-flagged guard page created by `map_user_stack`.
    pub fn unmap_user_stack(&mut self, stack_base: VirtAddr) -> Result<(), Errno> {
        let res = self.unmap_area(stack_base);
        if let Some(guard_addr) = stack_base.as_usize().checked_sub(PAGE_SIZE) {
            let guard_va = VirtAddr::new(guard_addr);
            let is_guard = self
                .find_area(guard_va)
                .map(|a| a.start == guard_va && a.size == PAGE_SIZE && a.flags == AreaFlags::empty())
                .unwrap_or(false);
            if is_guard {
                let _ = self.unmap_area(guard_va);
            }
        }
        res
    }

    /// Maps an ELF segment range, gracefully sharing boundary 4KB pages with adjacent segments.
    pub fn map_segment_range(&mut self, start: VirtAddr, size: usize, flags: AreaFlags) -> Result<(), Errno> {
        if size == 0 { return Ok(()); }
        let aligned_start = start.align_down(PAGE_SIZE);
        let end_va = start.as_usize().checked_add(size).ok_or(Errno::EInval)?;
        let aligned_end = end_va
            .checked_add(PAGE_SIZE - 1)
            .ok_or(Errno::EInval)?
            & !(PAGE_SIZE - 1);
        if !is_valid_user_range(aligned_start.as_usize(), aligned_end - aligned_start.as_usize()) {
            return Err(Errno::EInval);
        }

        let want = flags | AreaFlags::USER;
        let mut page = aligned_start.as_usize();
        let mut run_start = 0usize;
        let mut run_frames: Vec<PhysAddr> = Vec::new();
        let mut run_flags = want;

        while page < aligned_end {
            let pva = VirtAddr::new(page);
            if let Some(key) = self.find_area_key(pva) {
                if !run_frames.is_empty() {
                    if let Err(e) = self.check_area_quota() {
                        Self::rollback_mapped_run(self.root_pt, run_start, &mut run_frames);
                        CurrentMmu::flush_tlb_asid(self.asid());
                        return Err(e);
                    }
                    let run_sz = run_frames.len() * PAGE_SIZE;
                    self.areas.insert(
                        run_start,
                        AsArea {
                            start: VirtAddr::new(run_start),
                            size: run_sz,
                            vmo_offset: 0,
                            flags: run_flags,
                            vmo: Arc::new(Mutex::new(VmoObject::new_backed(
                                run_sz,
                                false,
                                false,
                                core::mem::take(&mut run_frames),
                            ))),
                        },
                    );
                }
                if let Some(area) = self.areas.get_mut(&key) {
                    if area.flags == AreaFlags::empty() {
                        return Err(Errno::EExist);
                    }
                    let merged = area.flags | want;
                    if merged.contains(AreaFlags::WRITE | AreaFlags::EXEC) {
                        return Err(Errno::EInval);
                    }
                    area.flags = merged;
                    if let Some(pa) = CurrentMmu::translate_user_page(self.root_pt, pva) {
                        CurrentMmu::map_user_page(self.root_pt, pva, pa, merged)?;
                    }
                }
            } else {
                if run_frames.is_empty() {
                    self.check_area_quota()?;
                    let rem_pages = (aligned_end - page) / PAGE_SIZE;
                    run_frames.try_reserve_exact(rem_pages).map_err(|_| Errno::ENoMem)?;
                    run_start = page;
                    run_flags = want;
                }
                let Some(pa) = FRAME_ALLOCATOR.lock().alloc_user_zeroed_frame() else {
                    Self::rollback_mapped_run(self.root_pt, run_start, &mut run_frames);
                    CurrentMmu::flush_tlb_asid(self.asid());
                    return Err(Errno::ENoMem);
                };
                if let Err(e) = CurrentMmu::map_user_page(self.root_pt, pva, pa, want) {
                    FRAME_ALLOCATOR.lock().release_frame(pa);
                    Self::rollback_mapped_run(self.root_pt, run_start, &mut run_frames);
                    CurrentMmu::flush_tlb_asid(self.asid());
                    return Err(e);
                }
                run_frames.push(pa);
            }
            page += PAGE_SIZE;
        }

        if !run_frames.is_empty() {
            if let Err(e) = self.check_area_quota() {
                Self::rollback_mapped_run(self.root_pt, run_start, &mut run_frames);
                CurrentMmu::flush_tlb_asid(self.asid());
                return Err(e);
            }
            let run_sz = run_frames.len() * PAGE_SIZE;
            self.areas.insert(
                run_start,
                AsArea {
                    start: VirtAddr::new(run_start),
                    size: run_sz,
                    vmo_offset: 0,
                    flags: run_flags,
                    vmo: Arc::new(Mutex::new(VmoObject::new_backed(run_sz, false, false, run_frames))),
                },
            );
        }
        CurrentMmu::flush_tlb_asid(self.asid());
        Ok(())
    }

    /// Finds a free aligned user virtual address span `[va, va + size)` starting from `hint`.
    /// Automatically enforces 2MB VA alignment when `size >= PageSize::Size2M.bytes()`.
    pub fn find_free_region(&self, hint: usize, size: usize, align: usize) -> Option<VirtAddr> {
        let mut step = align.max(PAGE_SIZE);
        if size >= PageSize::Size2M.bytes() {
            step = step.max(PageSize::Size2M.bytes());
        }
        let mask = step - 1;
        let aligned_sz = size.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        let max_va = USER_VA_LIMIT.min(0x0000_003F_FFFF_0000);
        let mut va = hint.max(0x0100_0000).checked_add(mask)? & !mask;
        let initial_va = va;

        if let Some((&prev_start, prev)) = self.areas.range(..initial_va).next_back() {
            let prev_end = prev_start.saturating_add(prev.size);
            if prev_end > va {
                va = prev_end.checked_add(mask)? & !mask;
            }
        }
        for (&a_start, a) in self.areas.range(initial_va..) {
            let a_end = a_start.saturating_add(a.size);
            if a_end <= va {
                continue;
            }
            if va.checked_add(aligned_sz)? <= a_start {
                return Some(VirtAddr::new(va));
            }
            va = a_end.checked_add(mask)? & !mask;
        }
        if va.checked_add(aligned_sz)? <= max_va {
            Some(VirtAddr::new(va))
        } else {
            None
        }
    }

    /// Searches `[self.aslr_mmap_hint() .. max_va)` first, falling back to `0x1_0000_0000`
    /// if the virtual address span above the randomized hint is exhausted.
    pub fn find_free_region_aslr(&self, size: usize, align: usize) -> Option<VirtAddr> {
        let hint = self.aslr_mmap_hint();
        self.find_free_region(hint, size, align).or_else(|| {
            if hint > ASLR_MMAP_WINDOW_BASE {
                self.find_free_region(ASLR_MMAP_WINDOW_BASE, size, align)
            } else {
                None
            }
        })
    }

    /// Maps externally provided physical frames (e.g. contiguous DMA or device MMIO).
    pub fn map_backing_area(&mut self, start: VirtAddr, paddr: PhysAddr, size: usize, flags: AreaFlags) -> Result<(), Errno> {
        if !is_valid_user_range(start.as_usize(), size) {
            return Err(Errno::EInval);
        }
        if ((paddr.as_u64() as usize) & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EInval);
        }
        let aligned_start = start.align_down(PAGE_SIZE);
        let pages = (size.checked_add(PAGE_SIZE - 1).ok_or(Errno::EInval)? / PAGE_SIZE).max(1);
        let aligned_size = pages.checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
        self.check_overlap(aligned_start, aligned_size)?;
        self.check_area_quota()?;

        let is_mmio = flags.contains(AreaFlags::DEVICE);
        let effective_flags = if is_mmio {
            AreaFlags::from_bits_truncate(flags.bits() & !AreaFlags::EXEC.bits()) | AreaFlags::USER
        } else {
            flags | AreaFlags::USER
        };
        let mut frames = Vec::new();
        frames.try_reserve_exact(pages).map_err(|_| Errno::ENoMem)?;
        let huge_2m = !is_mmio
            && effective_flags.contains(AreaFlags::HUGE_2M)
            && (aligned_start.as_usize() & PageSize::Size2M.align_mask()) == 0
            && ((paddr.as_u64() as usize) & PageSize::Size2M.align_mask()) == 0
            && (aligned_size % PageSize::Size2M.bytes()) == 0;

        if huge_2m {
            let chunk_bytes = PageSize::Size2M.bytes();
            let chunks = aligned_size / chunk_bytes;
            for c in 0..chunks {
                let off = c * chunk_bytes;
                if let Err(e) = CurrentMmu::map_user_page_sized(
                    self.root_pt,
                    aligned_start.offset(off),
                    paddr.offset(off as u64),
                    PageSize::Size2M,
                    effective_flags,
                ) {
                    for rc in 0..c {
                        let _ = CurrentMmu::unmap_user_page(self.root_pt, aligned_start.offset(rc * chunk_bytes));
                    }
                    return Err(e);
                }
            }
            for i in 0..pages {
                frames.push(paddr.offset((i * PAGE_SIZE) as u64));
            }
        } else {
            for i in 0..pages {
                let pa = paddr.offset((i * PAGE_SIZE) as u64);
                if let Err(e) = CurrentMmu::map_user_page(
                    self.root_pt,
                    aligned_start.offset(i * PAGE_SIZE),
                    pa,
                    effective_flags,
                ) {
                    for ri in 0..i {
                        let _ = CurrentMmu::unmap_user_page(self.root_pt, aligned_start.offset(ri * PAGE_SIZE));
                    }
                    return Err(e);
                }
                frames.push(pa);
            }
        }
        self.areas.insert(
            aligned_start.as_usize(),
            AsArea {
                start: aligned_start,
                size: aligned_size,
                vmo_offset: 0,
                flags: effective_flags,
                vmo: Arc::new(Mutex::new(VmoObject::new_backed(
                    aligned_size,
                    is_mmio,
                    huge_2m,
                    frames,
                ))),
            },
        );
        CurrentMmu::flush_tlb_asid(self.asid());
        Ok(())
    }

    fn unmap_vmo_backing(root_pt: PhysAddr, area: &AsArea, asid: Asid, tlb_flush: bool, prune_pts: bool) {
        let vg = area.vmo.lock();
        let huge_2m = area.flags.contains(AreaFlags::HUGE_2M)
            && (area.start.as_usize() & PageSize::Size2M.align_mask()) == 0
            && (area.vmo_offset & PageSize::Size2M.align_mask()) == 0
            && (area.size % PageSize::Size2M.bytes()) == 0;
        let step = if huge_2m { PageSize::Size2M.bytes() } else { PAGE_SIZE };
        let avail_eager = vg
            .frames
            .len()
            .saturating_mul(PAGE_SIZE)
            .saturating_sub(area.vmo_offset);
        let total_bytes = area.size.min(avail_eager);
        let vmo_end = area.vmo_offset.saturating_add(area.size);
        let lazy_cnt = vg.lazy_frames.range(area.vmo_offset..vmo_end).count();
        let unmap_count = (total_bytes / step) + lazy_cnt;
        let small = tlb_flush && unmap_count <= 16 && !huge_2m;

        let mut off = 0usize;
        while off < total_bytes {
            let va = area.start.offset(off);
            let _ = CurrentMmu::unmap_user_page(root_pt, va);
            if small {
                CurrentMmu::flush_tlb_page(asid, va);
            }
            let is_2m_boundary = ((va.as_usize() + step) & PageSize::Size2M.align_mask()) == 0;
            if prune_pts && (huge_2m || is_2m_boundary || off + step >= total_bytes) {
                CurrentMmu::prune_empty_tables(root_pt, asid, va);
            }
            off += step;
        }
        for (&vmo_off, _) in vg.lazy_frames.range(area.vmo_offset..vmo_end) {
            let va = area.start.offset(vmo_off - area.vmo_offset);
            let _ = CurrentMmu::unmap_user_page(root_pt, va);
            if small {
                CurrentMmu::flush_tlb_page(asid, va);
            }
            if prune_pts {
                CurrentMmu::prune_empty_tables(root_pt, asid, va);
            }
        }
        if tlb_flush && !small && unmap_count > 0 {
            CurrentMmu::flush_tlb_asid(asid);
        }
    }

    /// Unmaps an area from this AddressSpace and drops its VMO reference (releasing frames when last ref drops).
    pub fn unmap_area(&mut self, start: VirtAddr) -> Result<(), Errno> {
        let key = self.find_area_key(start).ok_or(Errno::ENoEnt)?;
        let area = self.areas.remove(&key).ok_or(Errno::ENoEnt)?;
        Self::unmap_vmo_backing(self.root_pt, &area, self.asid(), true, true);
        drop(area);
        Ok(())
    }

    /// Updates `READ | WRITE | EXEC` protection flags on an existing non-MMIO area (`AsAreaChangeFlags`).
    pub fn change_area_flags(&mut self, start: VirtAddr, new_flags: AreaFlags) -> Result<(), Errno> {
        let key = self.find_area_key(start).ok_or(Errno::ENoEnt)?;

        let rw_mask = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::EXEC;
        let requested_rw = new_flags & rw_mask;
        if requested_rw.bits() == 0 || requested_rw.contains(AreaFlags::WRITE | AreaFlags::EXEC) {
            return Err(Errno::EInval);
        }

        let (old_flags, area_start, area_size, vmo_offset, vmo) = {
            let area = self.areas.get(&key).ok_or(Errno::ENoEnt)?;
            (area.flags, area.start, area.size, area.vmo_offset, Arc::clone(&area.vmo))
        };
        if old_flags == AreaFlags::empty() || old_flags.contains(AreaFlags::DEVICE) {
            return Err(Errno::EPerm);
        }

        let preserved = AreaFlags::from_bits_truncate(old_flags.bits() & !rw_mask.bits());
        let updated_flags = preserved | requested_rw | AreaFlags::USER;

        {
            let vg = vmo.lock();
            if vg.is_mmio {
                return Err(Errno::EPerm);
            }
            let chunk_bytes = PageSize::Size2M.bytes();
            let chunk_pages = chunk_bytes / PAGE_SIZE;
            let start_idx = vmo_offset / PAGE_SIZE;
            let area_pages = area_size / PAGE_SIZE;
            let avail_pages = vg.frames.len().saturating_sub(start_idx).min(area_pages);
            let is_huge_2m = updated_flags.contains(AreaFlags::HUGE_2M)
                && (area_start.as_usize() & PageSize::Size2M.align_mask()) == 0
                && (vmo_offset & PageSize::Size2M.align_mask()) == 0
                && (area_size % chunk_bytes) == 0
                && avail_pages >= area_pages;

            if is_huge_2m {
                let chunks = avail_pages / chunk_pages;
                for c in 0..chunks {
                    let va = area_start.offset(c * chunk_bytes);
                    let pa = vg.frames[start_idx + c * chunk_pages];
                    if CurrentMmu::translate_user_page(self.root_pt, va).is_some() {
                        CurrentMmu::map_user_page_sized(
                            self.root_pt,
                            va,
                            pa,
                            PageSize::Size2M,
                            updated_flags,
                        )?;
                        if updated_flags.contains(AreaFlags::EXEC) {
                            CurrentMmu::flush_icache_range(pa, chunk_bytes);
                        }
                    }
                }
            } else {
                for (i, &pa) in vg.frames.iter().skip(start_idx).take(avail_pages).enumerate() {
                    let va = area_start.offset(i * PAGE_SIZE);
                    if CurrentMmu::translate_user_page(self.root_pt, va).is_some() {
                        CurrentMmu::map_user_page(self.root_pt, va, pa, updated_flags)?;
                        if updated_flags.contains(AreaFlags::EXEC) {
                            CurrentMmu::flush_icache_range(pa, PAGE_SIZE);
                        }
                    }
                }
            }
            let vmo_end = vmo_offset.saturating_add(area_size);
            for (&off, &pa) in vg.lazy_frames.range(vmo_offset..vmo_end) {
                let va = area_start.offset(off - vmo_offset);
                if CurrentMmu::translate_user_page(self.root_pt, va).is_some() {
                    CurrentMmu::map_user_page(self.root_pt, va, pa, updated_flags)?;
                    if updated_flags.contains(AreaFlags::EXEC) {
                        CurrentMmu::flush_icache_range(pa, PAGE_SIZE);
                    }
                }
            }
        }

        if let Some(area) = self.areas.get_mut(&key) {
            area.flags = updated_flags;
        }
        CurrentMmu::flush_tlb_asid(self.asid());
        Ok(())
    }

    #[inline]
    fn checked_share_flags(src_flags: AreaFlags, req_flags: AreaFlags) -> Result<AreaFlags, Errno> {
        if src_flags == AreaFlags::empty() || !src_flags.contains(AreaFlags::USER) {
            return Err(Errno::EPerm);
        }
        let req_rw = req_flags & (AreaFlags::READ | AreaFlags::WRITE | AreaFlags::EXEC);
        let src_rw = src_flags & (AreaFlags::READ | AreaFlags::WRITE);
        if (req_rw.bits() & !src_rw.bits()) != 0 {
            return Err(Errno::EPerm);
        }
        let capped_rw = req_flags & src_rw;
        Ok(capped_rw
            | (req_flags & AreaFlags::WRITE_COMBINE)
            | (src_flags & (AreaFlags::LATE_RESERVE | AreaFlags::HUGE_2M | AreaFlags::WRITE_COMBINE)))
    }

    /// Shares physical backing VMO from an area into another `AddressSpace` at `dst_vaddr` in O(1).
    pub fn share_area(
        &self,
        src_vaddr: VirtAddr,
        dst: &mut AddressSpace,
        dst_vaddr: VirtAddr,
        flags: AreaFlags,
    ) -> Result<usize, Errno> {
        let area = self.find_area(src_vaddr).ok_or(Errno::ENoEnt)?;
        let eff_flags = Self::checked_share_flags(area.flags, flags)?;
        let off_in_area = src_vaddr
            .align_down(PAGE_SIZE)
            .as_usize()
            .saturating_sub(area.start.as_usize());
        let vmo_off = area.vmo_offset.checked_add(off_in_area).ok_or(Errno::EInval)?;
        let map_size = area.size.saturating_sub(off_in_area);
        dst.attach_shared_vmo_range(Arc::clone(&area.vmo), vmo_off, map_size, dst_vaddr, eff_flags)
    }

    /// Maps an `AsArea`'s shared `VmoObject` into `self` at `dst_vaddr` in O(1).
    pub fn share_within(&mut self, src_vaddr: VirtAddr, dst_vaddr: VirtAddr, flags: AreaFlags) -> Result<usize, Errno> {
        let (vmo, area_flags, vmo_off, map_size) = {
            let area = self.find_area(src_vaddr).ok_or(Errno::ENoEnt)?;
            let off_in_area = src_vaddr
                .align_down(PAGE_SIZE)
                .as_usize()
                .saturating_sub(area.start.as_usize());
            let vmo_off = area.vmo_offset.checked_add(off_in_area).ok_or(Errno::EInval)?;
            let map_size = area.size.saturating_sub(off_in_area);
            (Arc::clone(&area.vmo), area.flags, vmo_off, map_size)
        };
        let eff_flags = Self::checked_share_flags(area_flags, flags)?;
        self.attach_shared_vmo_range(vmo, vmo_off, map_size, dst_vaddr, eff_flags)
    }

    /// Attaches an entire existing `VmoObject` into `self` at `dst_vaddr` without cloning frame vectors.
    pub fn attach_shared_vmo(
        &mut self,
        vmo: Arc<Mutex<VmoObject>>,
        dst_vaddr: VirtAddr,
        flags: AreaFlags,
    ) -> Result<usize, Errno> {
        let full_size = vmo.lock().size;
        self.attach_shared_vmo_range(vmo, 0, full_size, dst_vaddr, flags)
    }

    /// Attaches a 4KB-aligned sub-range `[vmo_offset .. vmo_offset + map_size]` of `vmo` into `self`.
    pub fn attach_shared_vmo_range(
        &mut self,
        vmo: Arc<Mutex<VmoObject>>,
        vmo_offset: usize,
        map_size: usize,
        dst_vaddr: VirtAddr,
        flags: AreaFlags,
    ) -> Result<usize, Errno> {
        if map_size == 0 || (vmo_offset & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EInval);
        }
        let aligned_size = map_size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(Errno::EInval)?
            & !(PAGE_SIZE - 1);
        let vmo_end = vmo_offset.checked_add(aligned_size).ok_or(Errno::EInval)?;
        let dst_start = dst_vaddr.align_down(PAGE_SIZE);
        let chunk_bytes = PageSize::Size2M.bytes();
        let chunk_pages = chunk_bytes / PAGE_SIZE;

        let (is_mmio, is_huge_2m_vmo, is_lazy_vmo, can_huge_2m) = {
            let vg = vmo.lock();
            if vg.is_mmio {
                return Err(Errno::EPerm);
            }
            if vmo_end > vg.size || !is_valid_user_range(dst_start.as_usize(), aligned_size) {
                return Err(Errno::EInval);
            }
            self.check_overlap(dst_start, aligned_size)?;
            self.check_area_quota()?;
            let start_frame = vmo_offset / PAGE_SIZE;
            let page_count = aligned_size / PAGE_SIZE;
            let can_huge = !vg.is_mmio
                && (flags.contains(AreaFlags::HUGE_2M) || vg.is_huge_2m)
                && (dst_start.as_usize() & PageSize::Size2M.align_mask()) == 0
                && (vmo_offset & PageSize::Size2M.align_mask()) == 0
                && (aligned_size % chunk_bytes) == 0
                && vg.frames.len() >= start_frame + page_count
                && (0..(aligned_size / chunk_bytes)).all(|c| {
                    let base_pa = vg.frames[start_frame + c * chunk_pages].as_u64();
                    (base_pa as usize & PageSize::Size2M.align_mask()) == 0
                        && (0..chunk_pages).all(|j| {
                            vg.frames[start_frame + c * chunk_pages + j].as_u64()
                                == base_pa + (j * PAGE_SIZE) as u64
                        })
                });
            (vg.is_mmio, vg.is_huge_2m, vg.is_lazy, can_huge)
        };

        let allowed = (AreaFlags::READ
            | AreaFlags::WRITE
            | AreaFlags::USER
            | AreaFlags::LATE_RESERVE
            | AreaFlags::HUGE_2M
            | AreaFlags::WRITE_COMBINE)
            .bits();
        let mut shared_flags = AreaFlags::from_bits_truncate(
            (flags.bits() | if is_huge_2m_vmo { AreaFlags::HUGE_2M.bits() } else { 0 }) & allowed,
        ) | AreaFlags::USER;
        if is_mmio {
            shared_flags |= AreaFlags::DEVICE;
        }
        if is_lazy_vmo {
            shared_flags |= AreaFlags::LATE_RESERVE;
        }
        if !can_huge_2m {
            shared_flags = AreaFlags::from_bits_truncate(shared_flags.bits() & !AreaFlags::HUGE_2M.bits());
        }

        {
            let vg = vmo.lock();
            let start_frame = vmo_offset / PAGE_SIZE;
            let page_count = aligned_size / PAGE_SIZE;
            let avail_pages = vg.frames.len().saturating_sub(start_frame).min(page_count);
            let mut mapped_2m = 0usize;
            let mut mapped_4k = 0usize;
            let mut mapped_lazy: Vec<usize> = Vec::new();
            let lazy_count = vg.lazy_frames.range(vmo_offset..vmo_end).count();
            mapped_lazy
                .try_reserve_exact(lazy_count)
                .map_err(|_| Errno::ENoMem)?;
            let map_res: Result<(), Errno> = (|| {
                if can_huge_2m {
                    let chunks = aligned_size / chunk_bytes;
                    for c in 0..chunks {
                        let off = c * chunk_bytes;
                        let pa = vg.frames[start_frame + c * chunk_pages];
                        CurrentMmu::map_user_page_sized(
                            self.root_pt,
                            dst_start.offset(off),
                            pa,
                            PageSize::Size2M,
                            shared_flags,
                        )?;
                        mapped_2m += 1;
                    }
                } else {
                    for (i, &pa) in vg.frames.iter().skip(start_frame).take(avail_pages).enumerate() {
                        CurrentMmu::map_user_page(
                            self.root_pt,
                            dst_start.offset(i * PAGE_SIZE),
                            pa,
                            shared_flags,
                        )?;
                        mapped_4k += 1;
                    }
                }
                for (&vmo_off, &pa) in vg.lazy_frames.range(vmo_offset..vmo_end) {
                    let area_off = vmo_off - vmo_offset;
                    CurrentMmu::map_user_page(
                        self.root_pt,
                        dst_start.offset(area_off),
                        pa,
                        shared_flags,
                    )?;
                    mapped_lazy.push(area_off);
                }
                Ok(())
            })();

            if let Err(e) = map_res {
                for c in 0..mapped_2m {
                    let _ = CurrentMmu::unmap_user_page(self.root_pt, dst_start.offset(c * chunk_bytes));
                }
                for i in 0..mapped_4k {
                    let _ = CurrentMmu::unmap_user_page(self.root_pt, dst_start.offset(i * PAGE_SIZE));
                }
                for off in mapped_lazy {
                    let _ = CurrentMmu::unmap_user_page(self.root_pt, dst_start.offset(off));
                }
                return Err(e);
            }
        }

        self.areas.insert(
            dst_start.as_usize(),
            AsArea {
                start: dst_start,
                size: aligned_size,
                vmo_offset,
                flags: shared_flags,
                vmo,
            },
        );
        CurrentMmu::flush_tlb_asid(self.asid());
        Ok(aligned_size)
    }

    pub fn find_area(&self, addr: VirtAddr) -> Option<&AsArea> {
        let key = self.find_area_key(addr)?;
        self.areas.get(&key)
    }

    /// Strictly checks that `[ptr, ptr + size)` lies within a mapped `AsArea` with required flags.
    pub fn validate_range(&self, ptr: usize, size: usize, required: AreaFlags) -> Result<(), Errno> {
        if size == 0 { return Ok(()); }
        if !is_valid_user_range(ptr, size) {
            return Err(Errno::EInval);
        }
        let end = ptr.checked_add(size).ok_or(Errno::EInval)?;
        let mut cursor = ptr;
        while cursor < end {
            let area = self.find_area(VirtAddr::new(cursor)).ok_or(Errno::EPerm)?;
            if !area.flags.contains(required) {
                return Err(Errno::EPerm);
            }
            let area_end = area.start.as_usize().checked_add(area.size).ok_or(Errno::EInval)?;
            if area_end <= cursor {
                return Err(Errno::EPerm);
            }
            cursor = end.min(area_end);
        }
        Ok(())
    }

    /// Ensures `va` is backed by a physical frame (materializing or attaching shared `LATE_RESERVE` pages on demand).
    pub fn ensure_page_mapped(&mut self, va: VirtAddr, required: AreaFlags) -> Result<PhysAddr, Errno> {
        let key = self.find_area_key(va).ok_or(Errno::EBadMem)?;
        let (flags, area_start, vmo_offset, vmo) = {
            let area = self.areas.get(&key).ok_or(Errno::EBadMem)?;
            (area.flags, area.start, area.vmo_offset, Arc::clone(&area.vmo))
        };
        if flags == AreaFlags::empty() || !flags.contains(required) {
            return Err(Errno::EPerm);
        }

        if !flags.contains(AreaFlags::LATE_RESERVE) {
            return CurrentMmu::translate_user_page(self.root_pt, va).ok_or(Errno::EBadMem);
        }

        let page_va = va.align_down(PAGE_SIZE);
        let page_off = vmo_offset + (page_va.as_usize() - area_start.as_usize());
        let byte_off = (va.as_usize() & (PAGE_SIZE - 1)) as u64;

        let mut vg = vmo.lock();
        if !vg.frames.is_empty() {
            drop(vg);
            return CurrentMmu::translate_user_page(self.root_pt, va).ok_or(Errno::EBadMem);
        }
        if let Some(&pa) = vg.lazy_frames.get(&page_off) {
            if CurrentMmu::translate_user_page(self.root_pt, page_va) != Some(pa) {
                CurrentMmu::map_user_page(self.root_pt, page_va, pa, flags | AreaFlags::USER)?;
            }
            CurrentMmu::flush_tlb_page(self.asid(), page_va);
            return Ok(pa.offset(byte_off));
        }
        let pa = FRAME_ALLOCATOR
            .lock()
            .alloc_user_zeroed_frame()
            .ok_or(Errno::ENoMem)?;
        if let Err(e) = CurrentMmu::map_user_page(self.root_pt, page_va, pa, flags | AreaFlags::USER) {
            FRAME_ALLOCATOR.lock().release_frame(pa);
            return Err(e);
        }
        vg.lazy_frames.insert(page_off, pa);
        CurrentMmu::flush_tlb_page(self.asid(), page_va);
        Ok(pa.offset(byte_off))
    }

    /// Handles a user page fault at `va`, allocating on demand only for `LATE_RESERVE` areas.
    /// Any fault landing in an `AreaFlags::empty()` guard area or lacking `required` permissions returns `Err(Errno::EPerm)`.
    pub fn handle_page_fault_access(&mut self, va: VirtAddr, is_write: bool, is_exec: bool) -> Result<(), Errno> {
        let required = if is_exec {
            AreaFlags::EXEC | AreaFlags::USER
        } else if is_write {
            AreaFlags::WRITE | AreaFlags::USER
        } else {
            AreaFlags::READ | AreaFlags::USER
        };
        let area = self.find_area(va).ok_or(Errno::EBadMem)?;
        if area.flags == AreaFlags::empty() || !area.flags.contains(required) {
            return Err(Errno::EPerm);
        }
        if !area.flags.contains(AreaFlags::LATE_RESERVE) {
            return Err(Errno::EBadMem);
        }
        self.ensure_page_mapped(va, required).map(|_| ())
    }

    /// Handles a data read/write page fault at `va`.
    pub fn handle_page_fault(&mut self, va: VirtAddr, is_write: bool) -> Result<(), Errno> {
        self.handle_page_fault_access(va, is_write, false)
    }

    /// Ensures every 4KB page in `[ptr, ptr + size)` is mapped (populating `LATE_RESERVE` pages on demand).
    pub fn ensure_range_mapped(&mut self, ptr: usize, size: usize, required: AreaFlags) -> Result<(), Errno> {
        if size == 0 {
            return Ok(());
        }
        self.validate_range(ptr, size, required)?;
        let end = ptr.checked_add(size).ok_or(Errno::EInval)?;
        let mut cursor = ptr;
        while cursor < end {
            let (area_end, need_lazy) = {
                let area = self.find_area(VirtAddr::new(cursor)).ok_or(Errno::EPerm)?;
                let area_end = area.start.as_usize().checked_add(area.size).ok_or(Errno::EInval)?;
                (area_end, area.flags.contains(AreaFlags::LATE_RESERVE))
            };
            let seg_end = end.min(area_end);
            if need_lazy {
                let start_page = cursor & !(PAGE_SIZE - 1);
                let end_page = seg_end.checked_add(PAGE_SIZE - 1).ok_or(Errno::EInval)? & !(PAGE_SIZE - 1);
                let mut p = start_page;
                while p < end_page {
                    self.ensure_page_mapped(VirtAddr::new(p), required)?;
                    p += PAGE_SIZE;
                }
            }
            if seg_end <= cursor {
                return Err(Errno::EPerm);
            }
            cursor = seg_end;
        }
        Ok(())
    }

    /// Resolves, retains frame refcounts, and coalesces physical scatter-gather segments covering `[vaddr, vaddr + size)`.
    pub fn pin_pages(&mut self, vaddr: VirtAddr, size: usize) -> Result<PinnedPages, Errno> {
        if size == 0 || !is_valid_user_range(vaddr.as_usize(), size) {
            return Err(Errno::EInval);
        }
        let aligned_start = vaddr.align_down(PAGE_SIZE);
        let end = vaddr.as_usize().checked_add(size).ok_or(Errno::EInval)?;
        let aligned_end = end.checked_add(PAGE_SIZE - 1).ok_or(Errno::EInval)? & !(PAGE_SIZE - 1);
        self.validate_range(
            aligned_start.as_usize(),
            aligned_end - aligned_start.as_usize(),
            AreaFlags::READ | AreaFlags::WRITE,
        )?;

        let mut cursor = aligned_start.as_usize();
        while cursor < aligned_end {
            let area = self.find_area(VirtAddr::new(cursor)).ok_or(Errno::EPerm)?;
            if area.flags.contains(AreaFlags::DEVICE) || area.vmo.lock().is_mmio {
                return Err(Errno::EPerm);
            }
            let area_end = area.start.as_usize().checked_add(area.size).ok_or(Errno::EInval)?;
            if area_end <= cursor {
                return Err(Errno::EPerm);
            }
            cursor = aligned_end.min(area_end);
        }

        let page_count = (aligned_end - aligned_start.as_usize()) / PAGE_SIZE;
        let mut entries: Vec<DmaSgEntry> = Vec::new();
        let mut frames: Vec<PhysAddr> = Vec::new();
        frames.try_reserve_exact(page_count).map_err(|_| Errno::ENoMem)?;

        let mut cur = aligned_start.as_usize();
        while cur < aligned_end {
            let pa = self.ensure_page_mapped(VirtAddr::new(cur), AreaFlags::READ | AreaFlags::WRITE)?;
            frames.push(pa);
            if let Some(last) = entries.last_mut() {
                if last.phys_addr + (last.len as u64) == pa.as_u64() {
                    last.len += PAGE_SIZE;
                    cur += PAGE_SIZE;
                    continue;
                }
            }
            entries.try_reserve(1).map_err(|_| Errno::ENoMem)?;
            entries.push(DmaSgEntry {
                phys_addr: pa.as_u64(),
                len: PAGE_SIZE,
            });
            cur += PAGE_SIZE;
        }
        if !frames.is_empty() {
            let mut fa = FRAME_ALLOCATOR.lock();
            for &pa in &frames {
                fa.retain_frame(pa);
            }
        }
        Ok(PinnedPages {
            entries,
            frames,
            is_mmio: false,
        })
    }

    /// Immediately releases all mapped memory areas and user page table frames.
    pub fn release_all(&mut self) {
        let areas = core::mem::take(&mut self.areas);
        let had_areas = !areas.is_empty();
        let asid = self.asid();
        for (_, area) in areas {
            Self::unmap_vmo_backing(self.root_pt, &area, asid, false, false);
            drop(area);
        }
        if had_areas && asid.0 != 0 {
            CurrentMmu::flush_tlb_asid(asid);
        }
        if self.owns_pgtable {
            CurrentMmu::free_user_pgtable(self.root_pt);
            self.owns_pgtable = false;
            self.root_pt = CurrentMmu::kernel_pgtable();
        }
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        self.release_all();
    }
}
